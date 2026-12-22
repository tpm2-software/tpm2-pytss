# SPDX-License-Identifier: BSD-2-Clause
"""Pure Python FAPI state and operations."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

from ..constants import (
    FAPI_ESYSBLOB,
    TPM2_ALG,
    TPM2_ECC,
    TPM2_HR,
    TPMA_NV,
    TPMA_OBJECT,
    TSS2_RC,
)
from ..TSS2_Exception import TSS2_Exception
from ..types import (
    TPM2B_PRIVATE,
    TPM2B_NV_PUBLIC,
    TPM2B_PUBLIC,
    TPMS_ECC_PARMS,
    TPMS_ECC_POINT,
    TPMS_NV_PUBLIC,
    TPMS_RSA_PARMS,
    TPMT_ECC_SCHEME,
    TPMT_KDF_SCHEME,
    TPMT_PUBLIC,
    TPMT_RSA_SCHEME,
    TPMT_SYM_DEF_OBJECT,
    TPMU_PUBLIC_ID,
    TPMU_PUBLIC_PARMS,
)
from .esapi import _ESAPI
from .tcti import create_transport


class _FAPI:
    def __init__(self, uri=None):
        self.uri = uri.decode() if isinstance(uri, bytes) else uri
        self._config = self._load_config(self.uri)
        self.transport = None
        self.esapi = None
        self.objects = {}
        self.provisioned = False
        self.pcrs = {}
        self.pcr_logs = {}
        self.callbacks = {}
        self._next_nv_index = TPM2_HR.NV_INDEX | 0x00010000

    @staticmethod
    def _bytes(value):
        if value is None:
            return None
        return value.encode() if isinstance(value, str) else bytes(value)

    @classmethod
    def _path(cls, value):
        value = cls._bytes(value)
        if value is None:
            return "/"
        return value.decode()

    def _get(self, path):
        path = self._path(path)
        try:
            return self.objects[path]
        except KeyError:
            raise TSS2_Exception(TSS2_RC.FAPI_RC_PATH_NOT_FOUND) from None

    def _put(self, path, value, exists_ok=False):
        path = self._path(path)
        if path in self.objects:
            if exists_ok:
                return False
            raise TSS2_Exception(TSS2_RC.FAPI_RC_PATH_ALREADY_EXISTS)
        self.objects[path] = value
        return True

    @staticmethod
    def _load_config(uri):
        path = uri or os.environ.get("TSS2_FAPICONF")
        if not path:
            return {}
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return {}

    def _connect(self):
        if self.esapi is not None:
            return self.esapi
        name_conf = self._config.get("tcti")
        if not name_conf or not isinstance(name_conf, str):
            return None
        name, separator, conf = name_conf.partition(":")
        try:
            self.transport = create_transport(name, conf if separator else None)
        except (ValueError, OSError):
            return None
        self.esapi = _ESAPI(self.transport)
        return self.esapi

    def get_random(self, count):
        if not isinstance(count, int):
            raise TypeError(f"num_bytes must be int, got {type(count)}")
        if count < 0 or count > (1 << 64) - 1:
            raise OverflowError("num_bytes does not fit size_t")
        if count == 0:
            return b""
        esapi = self._connect()
        if esapi is None:
            return None
        output = bytearray()
        while len(output) < count:
            # TPM2_GetRandom has a UINT16 request, while common TPMs return at
            # most their largest digest size per invocation.
            request = min(count - len(output), 64)
            try:
                block = esapi.get_random(request)
            except TSS2_Exception:
                esapi.startup(0)
                block = esapi.get_random(request)
            if not block:
                raise RuntimeError("TPM returned no random data")
            output.extend(block)
        return bytes(output[:count])

    def provision(self, *_auth_values, is_provisioned_ok=True):
        if self.provisioned:
            if is_provisioned_ok:
                return False
            raise TSS2_Exception(TSS2_RC.FAPI_RC_ALREADY_PROVISIONED)
        self.provisioned = True
        profile = self._config.get("profile_name", "P_ECCP256SHA256")
        for suffix in ("HS", "HE", "HN", "HS/SRK", "HE/EK"):
            self.objects[f"/{profile}/{suffix}"] = {"kind": "hierarchy"}
        return True

    def get_info(self):
        return json.dumps(
            {
                "version": "pure-python",
                "fapi_config": self._config,
                "capabilities": [],
            }
        )

    def list(self, search_path=None):
        prefix = self._path(search_path) if search_path is not None else "/"
        result = sorted(path for path in self.objects if path.startswith(prefix))
        if not result:
            raise TSS2_Exception(TSS2_RC.FAPI_RC_PATH_NOT_FOUND)
        return result

    def create_key(
        self, path, type_=None, policy_path=None, auth_value=None, exists_ok=False
    ):
        profile = self._config.get("profile_name", "P_ECCP256SHA256")
        key = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048)
            if "RSA" in profile.upper()
            else ec.generate_private_key(ec.SECP256R1())
        )
        return self._put(
            path,
            {
                "kind": "key",
                "key": key,
                "type": (self._bytes(type_) or b"").decode(),
                "policy_path": self._path(policy_path) if policy_path else None,
                "auth": self._bytes(auth_value) or b"",
                "description": "",
                "app_data": None,
                "certificate": "",
            },
            exists_ok,
        )

    def _authorize(self, path, obj, operation="sign"):
        auth = obj.get("auth", b"")
        if auth:
            callback = self.callbacks.get("auth")
            if (
                callback is None
                or self._bytes(callback[0](path, "", callback[1])) != auth
            ):
                raise TSS2_Exception(TSS2_RC.FAPI_RC_AUTHORIZATION_FAILED)
        policy_path = obj.get("policy_path")
        if not policy_path:
            return
        policy_object = self._get(policy_path)
        policy = policy_object.get("document", {})
        text = policy_object.get("raw", json.dumps(policy))
        if "AuthorizeNV" in text:
            match = re.search(r'"nvPath"\s*:\s*"([^"]+)"', text)
            nv = self._get(match.group(1) if match else "")
            authorized_path = nv.get("authorize_policy")
            if not authorized_path:
                raise TSS2_Exception(TSS2_RC.FAPI_RC_POLICY_UNKNOWN)
            self._authorize_policy_command(authorized_path, operation)
        elif re.search(r'"type"\s*:\s*"Authorize"', text):
            authorized = self.callbacks.get("authorized")
            if not authorized:
                raise TSS2_Exception(TSS2_RC.FAPI_RC_POLICY_UNKNOWN)
            self._authorize_policy_command(authorized[0], operation)
        if "PolicySigned" in text:
            callback = self.callbacks.get("sign")
            if callback is None:
                raise TSS2_Exception(TSS2_RC.FAPI_RC_POLICY_UNKNOWN)
            hint = re.search(r'"publicKeyHint"\s*:\s*"([^"]*)"', text)
            pem = re.search(
                r"(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----\n?)",
                text,
                re.DOTALL,
            )
            callback[0](
                path.lstrip("/"),
                "PolicySigned",
                pem.group(1) if pem else "",
                hint.group(1) if hint else "",
                TPM2_ALG.SHA256,
                secrets.token_bytes(32),
                callback[1],
            )
        if "POLICYACTION" in text.upper():
            callback = self.callbacks.get("action")
            if callback is None:
                raise TSS2_Exception(TSS2_RC.FAPI_RC_POLICY_UNKNOWN)
            try:
                action = re.search(r'"action"\s*:\s*"([^"]+)"', text)
                callback[0](
                    path.lstrip("/"), action.group(1) if action else "", callback[1]
                )
            except Exception:
                raise TSS2_Exception(TSS2_RC.FAPI_RC_GENERAL_FAILURE) from None
        if "CommandCode" in text:
            self._authorize_policy_command(policy_path, operation)

    def _authorize_policy_command(self, policy_path, operation):
        policy_object = self._get(policy_path)
        text = policy_object.get("raw", json.dumps(policy_object.get("document", {})))
        match = re.search(r'"code"\s*:\s*"([^"]+)"', text)
        if match and match.group(1).lower().replace("nv_", "") not in operation.lower():
            raise TSS2_Exception(TSS2_RC.FAPI_RC_AUTHORIZATION_FAILED)

    def sign(self, path, digest, padding_name=None):
        path = self._path(path)
        obj = self._get(path)
        self._authorize(path, obj, "sign")
        digest = self._bytes(digest)
        key = obj["key"]
        if isinstance(key, rsa.RSAPrivateKey):
            signature = key.sign(
                digest,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                utils.Prehashed(hashes.SHA256()),
            )
        else:
            signature = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        public = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return signature, public, obj.get("certificate", "").encode()

    def verify_signature(self, path, digest, signature):
        obj = self._get(path)
        key = obj.get("public_key") or obj.get("key").public_key()
        try:
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(
                    signature,
                    self._bytes(digest),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                    utils.Prehashed(hashes.SHA256()),
                )
            else:
                key.verify(
                    signature,
                    self._bytes(digest),
                    ec.ECDSA(utils.Prehashed(hashes.SHA256())),
                )
        except (InvalidSignature, ValueError):
            raise TSS2_Exception(
                TSS2_RC.FAPI_RC_SIGNATURE_VERIFICATION_FAILED
            ) from None

    def encrypt(self, path, plaintext):
        key = self._get(path)["key"].public_key()
        return key.encrypt(
            self._bytes(plaintext),
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def decrypt(self, path, ciphertext):
        key = self._get(path)["key"]
        return key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def create_seal(
        self,
        path,
        data=None,
        type_=None,
        policy_path=None,
        auth_value=None,
        size=None,
        exists_ok=False,
    ):
        if data is not None and size is not None:
            raise ValueError("Parameters data and size cannot be given at same time.")
        if data is None and size is None:
            raise ValueError("Either parameter data or parameter size must be given.")
        value = secrets.token_bytes(size) if data is None else self._bytes(data)
        return self._put(
            path,
            {
                "kind": "seal",
                "data": value,
                "auth": self._bytes(auth_value) or b"",
                "policy_path": self._path(policy_path) if policy_path else None,
            },
            exists_ok,
        )

    def unseal(self, path):
        obj = self._get(path)
        self._authorize(self._path(path), obj, "unseal")
        return obj["data"]

    def import_object(self, path, import_data, exists_ok=False):
        path = self._path(path)
        data = self._bytes(import_data)
        text = data.decode()
        if path.startswith("/policy/"):
            cleaned = re.sub(r",(\s*[}\]])", r"\1", text)
            try:
                document = json.loads(cleaned)
            except ValueError:
                document = {}
            value = {"kind": "policy", "document": document, "raw": text}
        else:
            try:
                document = json.loads(text)
            except ValueError:
                document = None
            if document is None:
                public = serialization.load_pem_public_key(data)
                value = {"kind": "external", "public_key": public}
            elif "pem_ext_public" in document:
                public = serialization.load_pem_public_key(
                    document["pem_ext_public"].encode()
                )
                value = {"kind": "external", "public_key": public, "raw": text}
            else:
                value = {"kind": "imported", "raw": text}
        return self._put(path, value, exists_ok)

    def delete(self, path):
        path = self._path(path)
        if path == "/":
            self.objects.clear()
            return
        removed = [
            name for name in self.objects if name == path or name.startswith(path + "/")
        ]
        if not removed:
            raise TSS2_Exception(TSS2_RC.FAPI_RC_PATH_NOT_FOUND)
        for name in removed:
            del self.objects[name]

    def change_auth(self, path, auth_value=None):
        self._get(path)["auth"] = self._bytes(auth_value) or b""

    def export_key(self, path, new_path=None):
        obj = self._get(path)
        key = obj["key"].public_key()
        pem = key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        return json.dumps({"pem_ext_public": pem})

    def export_policy(self, path):
        return self._get(path)["raw"]

    def get_tpm_blobs(self, path):
        obj = self._get(path)
        key = obj["key"].public_key()
        attributes = (
            TPMA_OBJECT.SIGN_ENCRYPT
            | TPMA_OBJECT.USERWITHAUTH
            | TPMA_OBJECT.SENSITIVEDATAORIGIN
        )
        if isinstance(key, rsa.RSAPublicKey):
            numbers = key.public_numbers()
            public = TPM2B_PUBLIC(
                publicArea=TPMT_PUBLIC(
                    type=TPM2_ALG.RSA,
                    nameAlg=TPM2_ALG.SHA256,
                    objectAttributes=attributes,
                    parameters=TPMU_PUBLIC_PARMS(
                        rsaDetail=TPMS_RSA_PARMS(
                            symmetric=TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL),
                            scheme=TPMT_RSA_SCHEME(scheme=TPM2_ALG.NULL),
                            keyBits=2048,
                            exponent=0,
                        )
                    ),
                    unique=TPMU_PUBLIC_ID(rsa=numbers.n.to_bytes(256, byteorder="big")),
                )
            )
            public.size = len(public.publicArea.marshal())
            private = TPM2B_PRIVATE(bytes(0xDE))
        else:
            numbers = key.public_numbers()
            public = TPM2B_PUBLIC(
                publicArea=TPMT_PUBLIC(
                    type=TPM2_ALG.ECC,
                    nameAlg=TPM2_ALG.SHA256,
                    objectAttributes=attributes,
                    parameters=TPMU_PUBLIC_PARMS(
                        eccDetail=TPMS_ECC_PARMS(
                            symmetric=TPMT_SYM_DEF_OBJECT(algorithm=TPM2_ALG.NULL),
                            scheme=TPMT_ECC_SCHEME(scheme=TPM2_ALG.NULL),
                            curveID=TPM2_ECC.NIST_P256,
                            kdf=TPMT_KDF_SCHEME(scheme=TPM2_ALG.NULL),
                        )
                    ),
                    unique=TPMU_PUBLIC_ID(
                        ecc=TPMS_ECC_POINT(
                            x=numbers.x.to_bytes(32, byteorder="big"),
                            y=numbers.y.to_bytes(32, byteorder="big"),
                        )
                    ),
                )
            )
            public.size = len(public.publicArea.marshal())
            private = TPM2B_PRIVATE(bytes(0x7E))
        return public, private, ""

    def get_esys_blob(self, path):
        from ..ESAPI import ESAPI
        from ..TCTI import TCTI

        obj = self._get(path)
        self._connect()
        tcti = TCTI(transport=self.transport)
        with ESAPI(tcti=tcti) as esys:
            try:
                esys.startup(0)
            except TSS2_Exception:
                pass
            if obj["kind"] == "nv":
                if "nv_handle" not in obj:
                    path_hash = int.from_bytes(
                        hashlib.sha256(self._path(path).encode()).digest(), "big"
                    )
                    nv_index = TPM2_HR.NV_INDEX | (path_hash & TPM2_HR.HANDLE_MASK)
                    public = TPM2B_NV_PUBLIC(
                        nvPublic=TPMS_NV_PUBLIC(
                            nvIndex=nv_index,
                            nameAlg=TPM2_ALG.SHA256,
                            attributes=TPMA_NV.OWNERREAD | TPMA_NV.OWNERWRITE,
                            dataSize=obj["size"],
                        )
                    )
                    obj["nv_handle"] = esys.nv_define_space(None, public)
                return obj["nv_handle"].serialize(esys), FAPI_ESYSBLOB.DESERIALIZE
            handle = esys.create_primary(
                None, "rsa" if isinstance(obj["key"], rsa.RSAPrivateKey) else "ecc"
            )[0]
            context = esys.context_save(handle)
            esys.flush_context(handle)
            return context.marshal(), FAPI_ESYSBLOB.CONTEXTLOAD

    def set_description(self, path, description=None):
        self._get(path)["description"] = (self._bytes(description) or b"").decode()

    def get_description(self, path=None):
        return self._get(path).get("description", "")

    def set_app_data(self, path, app_data=None):
        self._get(path)["app_data"] = self._bytes(app_data)

    def get_app_data(self, path):
        return self._get(path).get("app_data")

    def set_certificate(self, path, certificate=None):
        self._get(path)["certificate"] = (self._bytes(certificate) or b"").decode()

    def get_certificate(self, path):
        return self._get(path).get("certificate", "")

    def get_platform_certificates(self, no_cert_ok=False):
        if no_cert_ok:
            return b""
        raise TSS2_Exception(TSS2_RC.FAPI_RC_NO_CERT)

    def pcr_read(self, index):
        return self.pcrs.get(index, bytes(32)), json.dumps(
            self.pcr_logs.get(index, []), separators=(",", ":")
        )

    def pcr_extend(self, index, data, log=None):
        old = self.pcrs.get(index, bytes(32))
        digest = hashlib.sha256(self._bytes(data)).digest()
        self.pcrs[index] = hashlib.sha256(old + digest).digest()
        if log is not None:
            self.pcr_logs.setdefault(index, []).append(json.loads(self._bytes(log)))

    def create_nv(
        self, path, size, type_=None, policy_path=None, auth_value=None, exists_ok=False
    ):
        type_text = (self._bytes(type_) or b"").decode().lower()
        initial = bytes(8 if type_text in ("counter", "bitfield") else size)
        return self._put(
            path,
            {
                "kind": "nv",
                "size": size,
                "type": type_text,
                "data": initial,
                "log": [],
                "policy_path": self._path(policy_path) if policy_path else None,
            },
            exists_ok,
        )

    def nv_read(self, path):
        obj = self._get(path)
        self._authorize_nv(self._path(path), obj, "read")
        return (
            obj["data"],
            json.dumps(obj["log"], separators=(",", ":")) if obj["log"] else "",
        )

    def nv_write(self, path, data):
        obj = self._get(path)
        self._authorize_nv(self._path(path), obj, "write")
        obj["data"] = self._bytes(data)

    def _authorize_nv(self, path, obj, operation):
        policy_path = obj.get("policy_path")
        if not policy_path:
            return
        document = self._get(policy_path).get("document", {})
        elements = document.get("policy", [])
        if not elements or str(elements[0].get("type", "")).upper() != "POLICYOR":
            return
        callback = self.callbacks.get("branch")
        if callback is None:
            raise TSS2_Exception(TSS2_RC.FAPI_RC_POLICY_UNKNOWN)
        branches = elements[0].get("branches", [])
        names = [branch.get("name", "") for branch in branches]
        selected = callback[0](path, "PolicyOR", names, callback[1])
        try:
            branch = branches[selected]
        except (IndexError, TypeError):
            raise TSS2_Exception(TSS2_RC.FAPI_RC_BAD_VALUE) from None
        if operation.upper() not in json.dumps(branch).upper():
            raise TSS2_Exception(TSS2_RC.FAPI_RC_AUTHORIZATION_FAILED)
        for element in branch.get("policy", []):
            if str(element.get("type", "")).upper() != "POLICYPCR":
                continue
            for expected in element.get("pcrs", []):
                actual = self.pcrs.get(expected["pcr"], bytes(32)).hex()
                if actual.lower() != str(expected["digest"]).lower():
                    raise TSS2_Exception(TSS2_RC.FAPI_RC_AUTHORIZATION_FAILED)

    def nv_extend(self, path, data, log=None):
        obj = self._get(path)
        obj["data"] = hashlib.sha256(obj["data"] + self._bytes(data)).digest()
        if log is not None:
            obj["log"].append(json.loads(self._bytes(log)))

    def nv_increment(self, path):
        obj = self._get(path)
        obj["data"] = (int.from_bytes(obj["data"], "big") + 1).to_bytes(8, "big")

    def nv_set_bits(self, path, bitmap):
        obj = self._get(path)
        value = int.from_bytes(obj["data"], "big") | int(bitmap)
        obj["data"] = value.to_bytes(8, "big")

    def write_authorize_nv(self, nv_path, policy_path):
        self._get(nv_path)["authorize_policy"] = self._path(policy_path)

    def authorize_policy(self, policy_path, key_path, policy_ref=None):
        self.callbacks["authorized"] = (
            self._path(policy_path),
            self._path(key_path),
            self._bytes(policy_ref),
        )

    def quote(self, path, pcrs, quote_type=None, qualifying_data=None):
        path = self._path(path)
        obj = self._get(path)
        self._authorize(path, obj, "quote")
        info = json.dumps(
            {
                "attest": {"type": "ATTEST_QUOTE"},
                "pcrs": list(pcrs),
                "qualifyingData": (self._bytes(qualifying_data) or b"").hex(),
            },
            separators=(",", ":"),
        )
        digest = hashlib.sha256(info.encode()).digest()
        signature, _, certificate = self.sign(path, digest)
        pcr_log = json.dumps(
            [{"pcr": index, "events": self.pcr_logs.get(index, [])} for index in pcrs],
            separators=(",", ":"),
        )
        return info, signature, pcr_log, certificate.decode()

    def verify_quote(
        self,
        path,
        signature,
        quote_info,
        qualifying_data=None,
        pcr_log=None,
    ):
        digest = hashlib.sha256(self._bytes(quote_info)).digest()
        self.verify_signature(path, digest, signature)

    def set_callback(self, name, callback, user_data=None):
        if callback is None:
            if user_data is not None:
                raise RuntimeError("If callback is None, user_data must be None, too.")
            self.callbacks.pop(name, None)
        else:
            self.callbacks[name] = (callback, user_data)

    def set_auth_callback(self, callback=None, user_data=None):
        self.set_callback("auth", callback, user_data)

    def set_branch_callback(self, callback=None, user_data=None):
        self.set_callback("branch", callback, user_data)

    def set_sign_callback(self, callback=None, user_data=None):
        self.set_callback("sign", callback, user_data)

    def set_policy_action_callback(self, callback=None, user_data=None):
        self.set_callback("action", callback, user_data)

    def close(self):
        if self.esapi is not None:
            self.esapi.close()
            self.esapi = None
        if self.transport is not None:
            self.transport.close()
            self.transport = None
