# SPDX-License-Identifier: BSD-2-Clause
"""Pure Python ESAPI command engine and resource metadata.

This module owns TPM wire framing and the state maintained for ESYS_TR resources.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import copy
import hashlib
import hmac
import secrets
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ..constants import (
    ESYS_TR,
    TPM2_ALG,
    TPM2_CC,
    TPM2_HR,
    TPM2_HT,
    TPM2_RC,
    TPM2_RH,
    TPM2_SE,
    TPM2_ST,
    TPMA_SESSION,
    TSS2_RC,
)
from ..TSS2_Exception import TSS2_Exception
from ..types import TPM2B_NONCE
from .mu import marshal, unmarshal


_HEADER = struct.Struct(">HII")
_NO_SESSIONS = int(TPM2_ST.NO_SESSIONS)


@dataclass
class Resource:
    esys_handle: int
    tpm_handle: int
    name: bytes = b""
    auth: bytes = b""
    public: object = None
    qualified_name: bytes = b""


@dataclass
class Session(Resource):
    nonce_tpm: bytes = b""
    nonce_caller: bytes = b""
    attributes: int = 0
    session_key: bytes = b""
    auth_hash: int = 0
    bound_entity: bytes = b""
    symmetric: object = None
    policy_digest: bytes = b""
    metadata: dict = field(default_factory=dict)


class _ESAPI:
    """TPM command dispatcher with ESAPI-compatible resource bookkeeping."""

    def __init__(self, transport):
        self.transport = transport
        self.resources = {}
        self.closed_handles = set()
        self._saved_contexts = {}
        self._next_esys_handle = 0xFE000000
        self._install_permanent_resources()

    def _install_permanent_resources(self):
        mapping = {
            ESYS_TR.OWNER: TPM2_RH.OWNER,
            ESYS_TR.NULL: TPM2_RH.NULL,
            ESYS_TR.LOCKOUT: TPM2_RH.LOCKOUT,
            ESYS_TR.ENDORSEMENT: TPM2_RH.ENDORSEMENT,
            ESYS_TR.PLATFORM: TPM2_RH.PLATFORM,
            ESYS_TR.PLATFORM_NV: TPM2_RH.PLATFORM_NV,
        }
        for esys_handle, tpm_handle in mapping.items():
            self.resources[int(esys_handle)] = Resource(
                int(esys_handle), int(tpm_handle), int(tpm_handle).to_bytes(4, "big")
            )
        for pcr in range(32):
            self.resources[pcr] = Resource(pcr, pcr, pcr.to_bytes(4, "big"))

    def execute(
        self,
        command_code,
        parameters=b"",
        handles=(),
        auth_values=(),
        session_auths=(),
        handle_names=(),
        response_handle_count=0,
    ):
        body = b"".join(int(handle).to_bytes(4, "big") for handle in handles)
        auth_values = tuple(bytes(value) for value in auth_values)
        session_auths = tuple(session_auths)
        if auth_values and session_auths:
            raise ValueError("password and HMAC authorization cannot be mixed")
        command_sessions = []
        if session_auths:
            if not handle_names:
                handle_names = tuple(
                    int(handle).to_bytes(4, "big") for handle in handles
                )
            cp_buffer = (
                int(command_code).to_bytes(4, "big")
                + b"".join(bytes(name) for name in handle_names)
                + bytes(parameters)
            )
            authorizations = []
            for session_auth in session_auths:
                session_handle, auth_value = session_auth[:2]
                response_auth = session_auth[2] if len(session_auth) > 2 else auth_value
                if int(session_handle) == int(ESYS_TR.PASSWORD):
                    authorizations.append(
                        struct.pack(">IH", int(TPM2_RH.PW), 0)
                        + b"\x00"
                        + len(auth_value).to_bytes(2, "big")
                        + bytes(auth_value)
                    )
                    command_sessions.append((None, b"", b"", True))
                    continue
                session = self.resources.get(int(session_handle))
                if not isinstance(session, Session):
                    raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)
                attributes = int(session.attributes) & 0xFF
                policy_without_auth = (
                    session.metadata.get("session_type") != TPM2_SE.HMAC
                    and not session.metadata.get("auth_value")
                    and not session.session_key
                )
                if policy_without_auth:
                    needs_nonce = attributes & int(
                        TPMA_SESSION.ENCRYPT | TPMA_SESSION.DECRYPT
                    )
                    nonce_caller = (
                        secrets.token_bytes(self._digest_size(session.auth_hash))
                        if needs_nonce
                        else b""
                    )
                    auth_hmac = b""
                else:
                    nonce_caller = secrets.token_bytes(
                        self._digest_size(session.auth_hash)
                    )
                    cp_hash = self._hash(session.auth_hash, cp_buffer)
                    auth_hmac = hmac.new(
                        session.session_key + bytes(auth_value),
                        cp_hash
                        + nonce_caller
                        + session.nonce_tpm
                        + bytes((attributes,)),
                        self._hash_name(session.auth_hash),
                    ).digest()
                authorizations.append(
                    int(session.tpm_handle).to_bytes(4, "big")
                    + len(nonce_caller).to_bytes(2, "big")
                    + nonce_caller
                    + bytes((attributes,))
                    + len(auth_hmac).to_bytes(2, "big")
                    + auth_hmac
                )
                command_sessions.append(
                    (session, nonce_caller, bytes(response_auth), policy_without_auth)
                )
            authorization = b"".join(authorizations)
            body += len(authorization).to_bytes(4, "big") + authorization
            tag = int(TPM2_ST.SESSIONS)
        elif auth_values:
            authorization = b"".join(
                struct.pack(">IH", int(TPM2_RH.PW), 0)
                + b"\x00"
                + len(value).to_bytes(2, "big")
                + value
                for value in auth_values
            )
            body += len(authorization).to_bytes(4, "big") + authorization
            tag = int(TPM2_ST.SESSIONS)
        else:
            tag = _NO_SESSIONS
        body += bytes(parameters)
        command = _HEADER.pack(tag, _HEADER.size + len(body), int(command_code)) + body
        self.transport.transmit(command)
        response = self.transport.receive()
        if len(response) < _HEADER.size:
            raise ValueError("TPM response is shorter than its header")
        tag, response_size, response_code = _HEADER.unpack_from(response)
        if response_size != len(response):
            raise ValueError("TPM response size does not match its header")
        if response_code:
            raise TSS2_Exception(response_code)
        offset = _HEADER.size
        response_handles = ()
        if response_handle_count:
            handle_bytes = response_handle_count * 4
            if len(response) < offset + handle_bytes:
                raise ValueError("TPM response handle area is truncated")
            response_handles = tuple(
                int.from_bytes(response[index : index + 4], "big")
                for index in range(offset, offset + handle_bytes, 4)
            )
            offset += handle_bytes
        if tag != _NO_SESSIONS:
            # Session-tagged responses prefix parameters with their byte size.
            if len(response) < offset + 4:
                raise ValueError("TPM session response has no parameter size")
            parameter_size = int.from_bytes(response[offset : offset + 4], "big")
            parameters = response[offset + 4 : offset + 4 + parameter_size]
            auth_response = response[offset + 4 + parameter_size :]
            for session, nonce_caller, auth_value, skip_hmac in command_sessions:
                nonce_tpm, attributes, response_hmac, auth_response = (
                    self._unmarshal_auth_response(auth_response)
                )
                if session is None:
                    continue
                rp_hash = self._hash(
                    session.auth_hash,
                    b"\x00\x00\x00\x00"
                    + int(command_code).to_bytes(4, "big")
                    + parameters,
                )
                expected = hmac.new(
                    session.session_key + auth_value,
                    rp_hash + nonce_tpm + nonce_caller + bytes((attributes,)),
                    self._hash_name(session.auth_hash),
                ).digest()
                if not skip_hmac and not hmac.compare_digest(expected, response_hmac):
                    raise ValueError("TPM response authorization HMAC is invalid")
                session.nonce_caller = nonce_caller
                session.nonce_tpm = nonce_tpm
                session.attributes = attributes
            if command_sessions and auth_response:
                raise ValueError("TPM response has trailing authorization data")
        else:
            parameters = response[offset:]
        if response_handle_count:
            return response_handles, parameters
        return parameters

    @staticmethod
    def _hash_name(algorithm):
        names = {
            int(TPM2_ALG.SHA1): "sha1",
            int(TPM2_ALG.SHA256): "sha256",
            int(TPM2_ALG.SHA384): "sha384",
            int(TPM2_ALG.SHA512): "sha512",
            int(TPM2_ALG.SHA3_256): "sha3_256",
            int(TPM2_ALG.SHA3_384): "sha3_384",
            int(TPM2_ALG.SHA3_512): "sha3_512",
        }
        try:
            return names[int(algorithm)]
        except KeyError as error:
            raise ValueError(f"unsupported TPM hash algorithm: {algorithm}") from error

    @classmethod
    def _hash(cls, algorithm, data):
        return hashlib.new(cls._hash_name(algorithm), data).digest()

    @classmethod
    def _digest_size(cls, algorithm):
        return hashlib.new(cls._hash_name(algorithm)).digest_size

    @staticmethod
    def _unmarshal_auth_response(data):
        if len(data) < 2:
            raise ValueError("TPM authorization response is truncated")
        nonce_size = int.from_bytes(data[:2], "big")
        offset = 2 + nonce_size
        if len(data) < offset + 3:
            raise ValueError("TPM authorization response is truncated")
        nonce = data[2:offset]
        attributes = data[offset]
        hmac_size = int.from_bytes(data[offset + 1 : offset + 3], "big")
        end = offset + 3 + hmac_size
        if len(data) < end:
            raise ValueError("TPM authorization response is truncated")
        return nonce, attributes, data[offset + 3 : end], data[end:]

    def password_auth(self, auth_handle, sessions):
        if tuple(sessions) != (ESYS_TR.PASSWORD, ESYS_TR.NONE, ESYS_TR.NONE):
            return None
        if int(auth_handle) in self.closed_handles:
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)
        resource = self.resources.get(int(auth_handle))
        return None if resource is None else resource.auth

    def password_auths(self, auth_handles, sessions):
        auth_handles = tuple(auth_handles)
        expected = (ESYS_TR.PASSWORD,) * len(auth_handles) + (ESYS_TR.NONE,) * (
            3 - len(auth_handles)
        )
        if tuple(sessions) != expected:
            return None
        resources = [self.resources.get(int(handle)) for handle in auth_handles]
        if any(resource is None for resource in resources):
            return None
        return tuple(resource.auth for resource in resources)

    def start_auth_session(
        self, tpm_key, bind, nonce_caller, session_type, symmetric, auth_hash
    ):
        if nonce_caller is None:
            nonce_bytes = secrets.token_bytes(self._digest_size(auth_hash))
        else:
            nonce_bytes = self._sized_bytes(nonce_caller)
        tpm_key_handle = int(TPM2_RH.NULL)
        encrypted_salt = b""
        salt = b""
        if int(tpm_key) != int(ESYS_TR.NONE):
            key_resource = self.resources.get(int(tpm_key))
            if key_resource is None or key_resource.public is None:
                return None
            tpm_key_handle = key_resource.tpm_handle
            public_area = key_resource.public.publicArea
            if int(public_area.type) != int(TPM2_ALG.RSA):
                return None
            rsa_buffer = public_area.unique.rsa
            modulus = int.from_bytes(bytes(rsa_buffer.buffer[: rsa_buffer.size]), "big")
            exponent = int(public_area.parameters.rsaDetail.exponent) or 65537
            name_algorithm = int(public_area.nameAlg)
            hash_algorithm = self._cryptography_hash(name_algorithm)
            salt = secrets.token_bytes(self._digest_size(name_algorithm))
            encrypted_salt = (
                rsa.RSAPublicNumbers(exponent, modulus)
                .public_key()
                .encrypt(
                    salt,
                    padding.OAEP(
                        mgf=padding.MGF1(hash_algorithm),
                        algorithm=hash_algorithm,
                        label=b"SECRET\x00",
                    ),
                )
            )
        bind_handle = int(TPM2_RH.NULL)
        bound_auth = b""
        if int(bind) != int(ESYS_TR.NONE):
            bind_resource = self.resources.get(int(bind))
            if bind_resource is None:
                return None
            bind_handle = bind_resource.tpm_handle
            bound_auth = bind_resource.auth
        request = (
            len(nonce_bytes).to_bytes(2, "big")
            + nonce_bytes
            + len(encrypted_salt).to_bytes(2, "big")
            + encrypted_salt
            + bytes((int(session_type),))
            + marshal(symmetric, "TPMT_SYM_DEF")
            + int(auth_hash).to_bytes(2, "big")
        )
        (session_handle,), parameters = self.execute(
            TPM2_CC.StartAuthSession,
            request,
            handles=(tpm_key_handle, bind_handle),
            response_handle_count=1,
        )
        nonce_tpm, consumed = unmarshal(parameters, "TPM2B_NONCE")
        if consumed != len(parameters):
            raise ValueError("TPM StartAuthSession response has trailing data")
        nonce_tpm_bytes = self._sized_bytes(nonce_tpm)
        session_key = b""
        if salt or bound_auth:
            session_key = self._kdfa(
                auth_hash,
                bound_auth + salt,
                b"ATH",
                nonce_tpm_bytes,
                nonce_bytes,
                self._digest_size(auth_hash) * 8,
            )
        self.register_resource(
            session_handle,
            session_handle,
            session=True,
            nonce_tpm=nonce_tpm_bytes,
            nonce_caller=nonce_bytes,
            attributes=int(TPMA_SESSION.CONTINUESESSION),
            auth_hash=int(auth_hash),
            symmetric=symmetric,
            session_key=session_key,
            bound_entity=bound_auth,
            metadata={
                "session_type": int(session_type),
                "salt": salt,
            },
        )
        return session_handle

    @classmethod
    def _kdfa(cls, algorithm, key, label, context_u, context_v, bits):
        result = bytearray()
        counter = 1
        while len(result) * 8 < bits:
            data = (
                counter.to_bytes(4, "big")
                + bytes(label)
                + b"\x00"
                + bytes(context_u)
                + bytes(context_v)
                + int(bits).to_bytes(4, "big")
            )
            result.extend(hmac.new(key, data, cls._hash_name(algorithm)).digest())
            counter += 1
        return bytes(result[: (bits + 7) // 8])

    @staticmethod
    def _cryptography_hash(algorithm):
        hash_types = {
            int(TPM2_ALG.SHA1): hashes.SHA1,
            int(TPM2_ALG.SHA256): hashes.SHA256,
            int(TPM2_ALG.SHA384): hashes.SHA384,
            int(TPM2_ALG.SHA512): hashes.SHA512,
            int(TPM2_ALG.SHA3_256): hashes.SHA3_256,
            int(TPM2_ALG.SHA3_384): hashes.SHA3_384,
            int(TPM2_ALG.SHA3_512): hashes.SHA3_512,
        }
        try:
            return hash_types[int(algorithm)]()
        except KeyError as error:
            raise ValueError(f"unsupported TPM hash algorithm: {algorithm}") from error

    def hierarchy_change_auth(self, auth_handle, new_auth, session_handle):
        resource = self.resources.get(int(auth_handle))
        hierarchy = self._resource_handle(auth_handle)
        if resource is None or hierarchy is None:
            return False
        self.execute(
            TPM2_CC.HierarchyChangeAuth,
            marshal(new_auth, "TPM2B_AUTH"),
            handles=(hierarchy,),
            session_auths=(
                (session_handle, resource.auth, self._sized_bytes(new_auth)),
            ),
            handle_names=(resource.name,),
        )
        self.set_auth(auth_handle, self._sized_bytes(new_auth))
        return True

    def startup(self, startup_type):
        try:
            self.execute(TPM2_CC.Startup, int(startup_type).to_bytes(2, "big"))
        except TSS2_Exception as exc:
            if exc.error != TPM2_RC.INITIALIZE:
                raise

    def shutdown(self, shutdown_type):
        self.execute(TPM2_CC.Shutdown, int(shutdown_type).to_bytes(2, "big"))

    def self_test(self, full_test):
        self.execute(TPM2_CC.SelfTest, bytes((bool(full_test),)))

    def incremental_self_test(self, algorithms):
        parameters = self.execute(
            TPM2_CC.IncrementalSelfTest, marshal(algorithms, "TPML_ALG")
        )
        value, consumed = unmarshal(parameters, "TPML_ALG")
        if consumed != len(parameters):
            raise ValueError("TPM IncrementalSelfTest response has trailing data")
        return value

    def get_test_result(self):
        parameters = self.execute(TPM2_CC.GetTestResult)
        value, consumed = unmarshal(parameters, "TPM2B_MAX_BUFFER")
        if len(parameters) != consumed + 4:
            raise ValueError("TPM GetTestResult response has an invalid size")
        return value, int.from_bytes(parameters[consumed:], "big")

    def get_random(self, count):
        parameters = self.execute(TPM2_CC.GetRandom, int(count).to_bytes(2, "big"))
        if len(parameters) < 2:
            raise ValueError("TPM GetRandom response has no size")
        size = int.from_bytes(parameters[:2], "big")
        if size > len(parameters) - 2:
            raise ValueError("TPM GetRandom response is truncated")
        return parameters[2 : 2 + size]

    def get_random_session(self, count, session):
        session_resource = self.resources.get(int(session))
        original_attributes = None
        if isinstance(session_resource, Session):
            original_attributes = session_resource.attributes
            session_resource.attributes &= ~int(TPMA_SESSION.DECRYPT)
        parameters = self.execute(
            TPM2_CC.GetRandom,
            int(count).to_bytes(2, "big"),
            session_auths=((session, b""),),
        )
        if original_attributes is not None:
            session_resource.attributes = (
                session_resource.attributes | original_attributes
            )
        if len(parameters) < 2:
            raise ValueError("TPM GetRandom response has no size")
        size = int.from_bytes(parameters[:2], "big")
        if size > len(parameters) - 2:
            raise ValueError("TPM GetRandom response is truncated")
        return parameters[2 : 2 + size]

    def stir_random(self, data):
        self.execute(TPM2_CC.StirRandom, marshal(data, "TPM2B_SENSITIVE_DATA"))

    def read_clock(self):
        parameters = self.execute(TPM2_CC.ReadClock)
        value, consumed = unmarshal(parameters, "TPMS_TIME_INFO")
        if consumed != len(parameters):
            raise ValueError("TPM ReadClock response has trailing data")
        return value

    def get_capability(self, capability, prop, count, session=None):
        request = struct.pack(">III", int(capability), int(prop), int(count))
        session_auths = () if session is None else ((session, b""),)
        parameters = self.execute(
            TPM2_CC.GetCapability, request, session_auths=session_auths
        )
        if not parameters:
            raise ValueError("TPM GetCapability response is truncated")
        value, consumed = unmarshal(parameters[1:], "TPMS_CAPABILITY_DATA")
        if consumed != len(parameters) - 1:
            raise ValueError("TPM GetCapability response has trailing data")
        return bool(parameters[0]), value

    def pcr_read(self, selection):
        parameters = self.execute(
            TPM2_CC.PCR_Read, marshal(selection, "TPML_PCR_SELECTION")
        )
        if len(parameters) < 4:
            raise ValueError("TPM PCR_Read response has no update counter")
        update_counter = int.from_bytes(parameters[:4], "big")
        selection_out, values = self._unmarshal_fields(
            parameters[4:], "TPML_PCR_SELECTION", "TPML_DIGEST"
        )
        return update_counter, selection_out, values

    def pcr_set_auth_policy(self, auth_handle, auth_policy, hash_alg, pcr_num):
        password = self.password_auth(
            auth_handle, (ESYS_TR.PASSWORD, ESYS_TR.NONE, ESYS_TR.NONE)
        )
        return self.hierarchy_command(
            TPM2_CC.PCR_SetAuthPolicy,
            auth_handle,
            marshal(auth_policy, "TPM2B_DIGEST")
            + int(hash_alg).to_bytes(2, "big")
            + int(pcr_num).to_bytes(4, "big"),
            password,
        )

    def pcr_set_auth_value(self, pcr_handle, auth):
        resource = self.resources.get(int(pcr_handle))
        tpm_handle = self._resource_handle(pcr_handle)
        if resource is None or tpm_handle is None:
            return False
        response = self.execute(
            TPM2_CC.PCR_SetAuthValue,
            marshal(auth, "TPM2B_DIGEST"),
            handles=(tpm_handle,),
            auth_values=(resource.auth,),
        )
        if response:
            raise ValueError("TPM PCR_SetAuthValue response has unexpected parameters")
        resource.auth = self._sized_bytes(auth)
        return True

    def ac_get_capability(self, ac, capability, count):
        tpm_handle = self._resource_handle(ac)
        if tpm_handle is None:
            tpm_handle = int(ac)
        parameters = self.execute(
            TPM2_CC.AC_GetCapability,
            struct.pack(">II", int(capability), int(count)),
            handles=(tpm_handle,),
        )
        if not parameters:
            raise ValueError("TPM AC_GetCapability response is truncated")
        capabilities, consumed = unmarshal(parameters[1:], "TPML_AC_CAPABILITIES")
        if consumed != len(parameters) - 1:
            raise ValueError("TPM AC_GetCapability response has trailing data")
        return bool(parameters[0]), capabilities

    def ac_send(self, ac, send_object, nv_auth_handle, data):
        handles = tuple(
            (
                self._resource_handle(handle)
                if self._resource_handle(handle) is not None
                else int(handle)
            )
            for handle in (send_object, nv_auth_handle, ac)
        )
        parameters = self.execute(
            TPM2_CC.AC_Send,
            marshal(data, "TPM2B_MAX_BUFFER"),
            handles=handles,
        )
        output, consumed = unmarshal(parameters, "TPMS_AC_OUTPUT")
        if consumed != len(parameters):
            raise ValueError("TPM AC_Send response has trailing data")
        return output

    def policy_ac_send_select(
        self, policy_session, object_name, auth_handle_name, ac_name, include_object
    ):
        tpm_handle = self._resource_handle(policy_session)
        if tpm_handle is None:
            tpm_handle = int(policy_session)
        parameters = (
            marshal(object_name, "TPM2B_NAME")
            + marshal(auth_handle_name, "TPM2B_NAME")
            + marshal(ac_name, "TPM2B_NAME")
            + bytes((int(include_object),))
        )
        response = self.execute(
            TPM2_CC.Policy_AC_SendSelect, parameters, handles=(tpm_handle,)
        )
        if response:
            raise ValueError(
                "TPM Policy_AC_SendSelect response has unexpected parameters"
            )

    def act_set_timeout(self, act_handle, start_timeout):
        resource = self.resources.get(int(act_handle))
        tpm_handle = resource.tpm_handle if resource is not None else int(act_handle)
        auth = resource.auth if resource is not None else b""
        response = self.execute(
            TPM2_CC.ACT_SetTimeout,
            int(start_timeout).to_bytes(4, "big"),
            handles=(tpm_handle,),
            auth_values=(auth,),
        )
        if response:
            raise ValueError("TPM ACT_SetTimeout response has unexpected parameters")

    def hash(self, data, hash_alg, hierarchy):
        resource = self.resources.get(int(hierarchy))
        hierarchy = resource.tpm_handle if resource is not None else hierarchy
        request = (
            marshal(data, "TPM2B_MAX_BUFFER")
            + int(hash_alg).to_bytes(2, "big")
            + int(hierarchy).to_bytes(4, "big")
        )
        parameters = self.execute(TPM2_CC.Hash, request)
        digest, validation = self._unmarshal_fields(
            parameters, "TPM2B_DIGEST", "TPMT_TK_HASHCHECK"
        )
        return digest, validation

    def ec_ephemeral(self, curve_id):
        parameters = self.execute(
            TPM2_CC.EC_Ephemeral, int(curve_id).to_bytes(2, "big")
        )
        point, consumed = unmarshal(parameters, "TPM2B_ECC_POINT")
        if len(parameters) != consumed + 2:
            raise ValueError("TPM EC_Ephemeral response has an invalid size")
        return point, int.from_bytes(parameters[consumed:], "big")

    @staticmethod
    def _sensitive_auth(in_sensitive):
        auth = in_sensitive.sensitive.userAuth
        return bytes(auth.buffer[: auth.size])

    def create_primary(
        self,
        primary_handle,
        in_sensitive,
        in_public,
        outside_info,
        creation_pcr,
        password,
    ):
        hierarchy = self._resource_handle(primary_handle)
        if hierarchy is None:
            return None
        request = b"".join(
            (
                marshal(in_sensitive, "TPM2B_SENSITIVE_CREATE"),
                marshal(in_public, "TPM2B_PUBLIC"),
                marshal(outside_info, "TPM2B_DATA"),
                marshal(creation_pcr, "TPML_PCR_SELECTION"),
            )
        )
        (object_handle,), parameters = self.execute(
            TPM2_CC.CreatePrimary,
            request,
            handles=(hierarchy,),
            auth_values=(password,),
            response_handle_count=1,
        )
        public, creation_data, creation_hash, creation_ticket, name = (
            self._unmarshal_fields(
                parameters,
                "TPM2B_PUBLIC",
                "TPM2B_CREATION_DATA",
                "TPM2B_DIGEST",
                "TPMT_TK_CREATION",
                "TPM2B_NAME",
            )
        )
        self.register_resource(
            object_handle,
            object_handle,
            auth=self._sensitive_auth(in_sensitive),
            public=public,
            name=bytes(name.name[: name.size]),
        )
        return object_handle, public, creation_data, creation_hash, creation_ticket

    def create(
        self,
        parent_handle,
        in_sensitive,
        in_public,
        outside_info,
        creation_pcr,
        password,
    ):
        parent = self._resource_handle(parent_handle)
        if parent is None:
            return None
        request = b"".join(
            (
                marshal(in_sensitive, "TPM2B_SENSITIVE_CREATE"),
                marshal(in_public, "TPM2B_PUBLIC"),
                marshal(outside_info, "TPM2B_DATA"),
                marshal(creation_pcr, "TPML_PCR_SELECTION"),
            )
        )
        parameters = self.execute(
            TPM2_CC.Create,
            request,
            handles=(parent,),
            auth_values=(password,),
        )
        return self._unmarshal_fields(
            parameters,
            "TPM2B_PRIVATE",
            "TPM2B_PUBLIC",
            "TPM2B_CREATION_DATA",
            "TPM2B_DIGEST",
            "TPMT_TK_CREATION",
        )

    def load(self, parent_handle, private, public, password):
        parent = self._resource_handle(parent_handle)
        if parent is None:
            return None
        request = marshal(private, "TPM2B_PRIVATE") + marshal(public, "TPM2B_PUBLIC")
        (object_handle,), parameters = self.execute(
            TPM2_CC.Load,
            request,
            handles=(parent,),
            auth_values=(password,),
            response_handle_count=1,
        )
        (name,) = self._unmarshal_fields(parameters, "TPM2B_NAME")
        return self.register_resource(
            object_handle,
            object_handle,
            public=public,
            name=bytes(name.name[: name.size]),
        )

    def load_external(self, private, public, hierarchy):
        resource = self.resources.get(int(hierarchy))
        hierarchy = resource.tpm_handle if resource is not None else int(hierarchy)
        private_data = (
            b"\x00\x00"
            if int(private.sensitiveArea.sensitiveType) == 0
            else marshal(private, "TPM2B_SENSITIVE")
        )
        request = (
            private_data
            + marshal(public, "TPM2B_PUBLIC")
            + hierarchy.to_bytes(4, "big")
        )
        (object_handle,), parameters = self.execute(
            TPM2_CC.LoadExternal,
            request,
            response_handle_count=1,
        )
        (name,) = self._unmarshal_fields(parameters, "TPM2B_NAME")
        return self.register_resource(
            object_handle,
            object_handle,
            public=public,
            name=bytes(name.name[: name.size]),
        )

    def create_loaded(self, parent_handle, sensitive, public_template, password):
        parent = self._resource_handle(parent_handle)
        if parent is None:
            return None
        request = marshal(sensitive, "TPM2B_SENSITIVE_CREATE") + marshal(
            public_template, "TPM2B_TEMPLATE"
        )
        (object_handle,), parameters = self.execute(
            TPM2_CC.CreateLoaded,
            request,
            handles=(parent,),
            auth_values=(password,),
            response_handle_count=1,
        )
        private, public, name = self._unmarshal_fields(
            parameters, "TPM2B_PRIVATE", "TPM2B_PUBLIC", "TPM2B_NAME"
        )
        self.register_resource(
            object_handle,
            object_handle,
            auth=self._sensitive_auth(sensitive),
            public=public,
            name=bytes(name.name[: name.size]),
        )
        return object_handle, private, public

    @staticmethod
    def _unmarshal_fields(parameters, *type_names):
        values = []
        offset = 0
        for type_name in type_names:
            value, consumed = unmarshal(parameters[offset:], type_name)
            values.append(value)
            offset += consumed
        if offset != len(parameters):
            raise ValueError("TPM response has trailing data")
        return values

    def command(
        self,
        command_code,
        *,
        handles=(),
        fields=(),
        raw=b"",
        auth_values=(),
        outputs=(),
    ):
        tpm_handles = tuple(self._resource_handle(handle) for handle in handles)
        if None in tpm_handles:
            return None
        parameters = b"".join(marshal(value, type_name) for value, type_name in fields)
        parameters += bytes(raw)
        response = self.execute(
            command_code,
            parameters,
            handles=tpm_handles,
            auth_values=auth_values,
        )
        if not outputs:
            if response:
                raise ValueError("TPM response has unexpected parameters")
            return ()
        return tuple(self._unmarshal_fields(response, *outputs))

    def rsa_encrypt(self, key, message, scheme, label):
        return self.command(
            TPM2_CC.RSA_Encrypt,
            handles=(key,),
            fields=(
                (message, "TPM2B_PUBLIC_KEY_RSA"),
                (scheme, "TPMT_RSA_DECRYPT"),
                (label, "TPM2B_DATA"),
            ),
            outputs=("TPM2B_PUBLIC_KEY_RSA",),
        )

    def rsa_decrypt(self, key, cipher_text, scheme, label, password):
        return self.command(
            TPM2_CC.RSA_Decrypt,
            handles=(key,),
            fields=(
                (cipher_text, "TPM2B_PUBLIC_KEY_RSA"),
                (scheme, "TPMT_RSA_DECRYPT"),
                (label, "TPM2B_DATA"),
            ),
            auth_values=(password,),
            outputs=("TPM2B_PUBLIC_KEY_RSA",),
        )

    def ecdh_key_gen(self, key):
        return self.command(
            TPM2_CC.ECDH_KeyGen,
            handles=(key,),
            outputs=("TPM2B_ECC_POINT", "TPM2B_ECC_POINT"),
        )

    def ecdh_zgen(self, key, point, password):
        return self.command(
            TPM2_CC.ECDH_ZGen,
            handles=(key,),
            fields=((point, "TPM2B_ECC_POINT"),),
            auth_values=(password,),
            outputs=("TPM2B_ECC_POINT",),
        )

    def commit(self, key, p1, s2, y2, password):
        tpm_handle = self._resource_handle(key)
        if tpm_handle is None:
            return None
        request = (
            marshal(p1, "TPM2B_ECC_POINT")
            + marshal(s2, "TPM2B_SENSITIVE_DATA")
            + marshal(y2, "TPM2B_ECC_PARAMETER")
        )
        response = self.execute(
            TPM2_CC.Commit,
            request,
            handles=(tpm_handle,),
            auth_values=(password,),
        )
        values = []
        offset = 0
        for _ in range(3):
            value, consumed = unmarshal(response[offset:], "TPM2B_ECC_POINT")
            values.append(value)
            offset += consumed
        if len(response) != offset + 2:
            raise ValueError("TPM Commit response has an invalid size")
        return *values, int.from_bytes(response[offset:], "big")

    def zgen_2phase(self, key, qs_b, qe_b, scheme, counter, password):
        return self.command(
            TPM2_CC.ZGen_2Phase,
            handles=(key,),
            fields=(
                (qs_b, "TPM2B_ECC_POINT"),
                (qe_b, "TPM2B_ECC_POINT"),
            ),
            raw=int(scheme).to_bytes(2, "big") + int(counter).to_bytes(2, "big"),
            auth_values=(password,),
            outputs=("TPM2B_ECC_POINT", "TPM2B_ECC_POINT"),
        )

    def test_parms(self, parameters):
        return self.command(
            TPM2_CC.TestParms,
            fields=((parameters, "TPMT_PUBLIC_PARMS"),),
        )

    def vendor_tcg_test(self, data):
        return self.command(
            TPM2_CC.Vendor_TCG_Test,
            fields=((data, "TPM2B_DATA"),),
            outputs=("TPM2B_DATA",),
        )

    def ecc_parameters(self, curve_id):
        response = self.execute(
            TPM2_CC.ECC_Parameters, int(curve_id).to_bytes(2, "big")
        )
        (parameters,) = self._unmarshal_fields(response, "TPMS_ALGORITHM_DETAIL_ECC")
        return parameters

    def verify_signature(self, key, digest, signature):
        return self.command(
            TPM2_CC.VerifySignature,
            handles=(key,),
            fields=((digest, "TPM2B_DIGEST"), (signature, "TPMT_SIGNATURE")),
            outputs=("TPMT_TK_VERIFIED",),
        )

    def make_credential(self, handle, credential, object_name):
        return self.command(
            TPM2_CC.MakeCredential,
            handles=(handle,),
            fields=(
                (credential, "TPM2B_DIGEST"),
                (object_name, "TPM2B_NAME"),
            ),
            outputs=("TPM2B_ID_OBJECT", "TPM2B_ENCRYPTED_SECRET"),
        )

    def activate_credential(
        self, activate_handle, key_handle, credential_blob, secret, auths
    ):
        return self.command(
            TPM2_CC.ActivateCredential,
            handles=(activate_handle, key_handle),
            fields=(
                (credential_blob, "TPM2B_ID_OBJECT"),
                (secret, "TPM2B_ENCRYPTED_SECRET"),
            ),
            auth_values=auths,
            outputs=("TPM2B_DIGEST",),
        )

    def certify(self, object_handle, sign_handle, data, scheme, auths):
        return self.command(
            TPM2_CC.Certify,
            handles=(object_handle, sign_handle),
            fields=((data, "TPM2B_DATA"), (scheme, "TPMT_SIG_SCHEME")),
            auth_values=auths,
            outputs=("TPM2B_ATTEST", "TPMT_SIGNATURE"),
        )

    def certify_creation(
        self,
        sign_handle,
        object_handle,
        data,
        creation_hash,
        scheme,
        ticket,
        password,
    ):
        return self.command(
            TPM2_CC.CertifyCreation,
            handles=(sign_handle, object_handle),
            fields=(
                (data, "TPM2B_DATA"),
                (creation_hash, "TPM2B_DIGEST"),
                (scheme, "TPMT_SIG_SCHEME"),
                (ticket, "TPMT_TK_CREATION"),
            ),
            auth_values=(password,),
            outputs=("TPM2B_ATTEST", "TPMT_SIGNATURE"),
        )

    def quote(self, sign_handle, data, scheme, selection, password):
        return self.command(
            TPM2_CC.Quote,
            handles=(sign_handle,),
            fields=(
                (data, "TPM2B_DATA"),
                (scheme, "TPMT_SIG_SCHEME"),
                (selection, "TPML_PCR_SELECTION"),
            ),
            auth_values=(password,),
            outputs=("TPM2B_ATTEST", "TPMT_SIGNATURE"),
        )

    def certify_x509(
        self, object_handle, sign_handle, reserved, scheme, certificate, auths
    ):
        return self.command(
            TPM2_CC.CertifyX509,
            handles=(object_handle, sign_handle),
            fields=(
                (reserved, "TPM2B_DATA"),
                (scheme, "TPMT_SIG_SCHEME"),
                (certificate, "TPM2B_MAX_BUFFER"),
            ),
            auth_values=auths,
            outputs=("TPM2B_MAX_BUFFER", "TPM2B_DIGEST", "TPMT_SIGNATURE"),
        )

    def get_session_audit_digest(
        self, privacy, sign, audit_session, data, scheme, auths
    ):
        return self.command(
            TPM2_CC.GetSessionAuditDigest,
            handles=(privacy, sign, audit_session),
            fields=((data, "TPM2B_DATA"), (scheme, "TPMT_SIG_SCHEME")),
            auth_values=auths,
            outputs=("TPM2B_ATTEST", "TPMT_SIGNATURE"),
        )

    def get_command_audit_digest(self, privacy, sign, data, scheme, auths):
        return self.command(
            TPM2_CC.GetCommandAuditDigest,
            handles=(privacy, sign),
            fields=((data, "TPM2B_DATA"), (scheme, "TPMT_SIG_SCHEME")),
            auth_values=auths,
            outputs=("TPM2B_ATTEST", "TPMT_SIGNATURE"),
        )

    def get_time(self, privacy, sign, data, scheme, auths):
        return self.command(
            TPM2_CC.GetTime,
            handles=(privacy, sign),
            fields=((data, "TPM2B_DATA"), (scheme, "TPMT_SIG_SCHEME")),
            auth_values=auths,
            outputs=("TPM2B_ATTEST", "TPMT_SIGNATURE"),
        )

    def hierarchy_command(self, command_code, handle, parameters, password):
        return self.command(
            command_code,
            handles=(handle,),
            raw=parameters,
            auth_values=(password,),
        )

    def hierarchy_fields(
        self, command_code, handle, fields, password, raw=b"", outputs=(), prefix=b""
    ):
        tpm_handle = self._resource_handle(handle)
        if tpm_handle is None:
            return None
        parameters = bytes(prefix) + b"".join(
            marshal(value, name) for value, name in fields
        )
        parameters += bytes(raw)
        response = self.execute(
            command_code,
            parameters,
            handles=(tpm_handle,),
            auth_values=(password,),
        )
        if not outputs:
            if response:
                raise ValueError("TPM response has unexpected parameters")
            return ()
        return tuple(self._unmarshal_fields(response, *outputs))

    def field_upgrade_start(self, authorization, key, digest, signature, password):
        return self.command(
            TPM2_CC.FieldUpgradeStart,
            handles=(authorization, key),
            fields=((digest, "TPM2B_DIGEST"), (signature, "TPMT_SIGNATURE")),
            auth_values=(password,),
        )

    def field_upgrade_data(self, data):
        return self.command(
            TPM2_CC.FieldUpgradeData,
            fields=((data, "TPM2B_MAX_BUFFER"),),
            outputs=("TPMT_HA", "TPMT_HA"),
        )

    def firmware_read(self, sequence_number):
        return self.command(
            TPM2_CC.FirmwareRead,
            raw=int(sequence_number).to_bytes(4, "big"),
            outputs=("TPM2B_MAX_BUFFER",),
        )

    def evict_control(self, auth_handle, object_handle, persistent_handle, password):
        auth = self._resource_handle(auth_handle)
        object_tpm_handle = self._resource_handle(object_handle)
        if auth is None or object_tpm_handle is None:
            return None
        self.execute(
            TPM2_CC.EvictControl,
            int(persistent_handle).to_bytes(4, "big"),
            handles=(auth, object_tpm_handle),
            auth_values=(password,),
        )
        if object_tpm_handle == int(persistent_handle):
            self.close_resource(object_handle)
            return int(ESYS_TR.NONE)
        source = self.resources.get(int(object_handle))
        metadata = {}
        if source is not None:
            metadata = {
                "name": source.name,
                "auth": source.auth,
                "public": source.public,
                "qualified_name": source.qualified_name,
            }
        self.register_resource(persistent_handle, persistent_handle, **metadata)
        return int(persistent_handle)

    def from_tpm_public(self, tpm_handle):
        self.closed_handles.discard(int(tpm_handle))
        handle_type = int(tpm_handle) >> TPM2_HR.SHIFT
        if handle_type == TPM2_HT.NV_INDEX:
            public, name = self.nv_read_public(tpm_handle)
            self.register_resource(
                tpm_handle,
                tpm_handle,
                public=public,
                name=bytes(name.name[: name.size]),
            )
        elif handle_type in (TPM2_HT.TRANSIENT, TPM2_HT.PERSISTENT):
            public, name, qualified_name = self.read_public(tpm_handle)
            self.register_resource(
                tpm_handle,
                tpm_handle,
                public=public,
                name=bytes(name.name[: name.size]),
                qualified_name=bytes(qualified_name.name[: qualified_name.size]),
            )
        else:
            self.register_resource(
                tpm_handle, tpm_handle, name=int(tpm_handle).to_bytes(4, "big")
            )
        return int(tpm_handle)

    def sign(self, key, digest, scheme, validation, password):
        return self.command(
            TPM2_CC.Sign,
            handles=(key,),
            fields=(
                (digest, "TPM2B_DIGEST"),
                (scheme, "TPMT_SIG_SCHEME"),
                (validation, "TPMT_TK_HASHCHECK"),
            ),
            auth_values=(password,),
            outputs=("TPMT_SIGNATURE",),
        )

    def hmac(self, key, buffer, hash_alg, password, *, command_code=TPM2_CC.HMAC):
        return self.command(
            command_code,
            handles=(key,),
            fields=((buffer, "TPM2B_MAX_BUFFER"),),
            raw=int(hash_alg).to_bytes(2, "big"),
            auth_values=(password,),
            outputs=("TPM2B_DIGEST",),
        )

    def unseal(self, item, password):
        return self.command(
            TPM2_CC.Unseal,
            handles=(item,),
            auth_values=(password,),
            outputs=("TPM2B_SENSITIVE_DATA",),
        )

    def object_change_auth(self, object_handle, parent_handle, new_auth, password):
        return self.command(
            TPM2_CC.ObjectChangeAuth,
            handles=(object_handle, parent_handle),
            fields=((new_auth, "TPM2B_AUTH"),),
            auth_values=(password,),
            outputs=("TPM2B_PRIVATE",),
        )

    def duplicate(
        self, object_handle, new_parent, encryption_key, symmetric, session_handle
    ):
        resource = self.resources.get(int(object_handle))
        handles = (
            self._resource_handle(object_handle),
            self._resource_handle(new_parent),
        )
        if resource is None or None in handles:
            return None
        return self._session_command(
            TPM2_CC.Duplicate,
            (object_handle, new_parent),
            (
                (encryption_key, "TPM2B_DATA"),
                (symmetric, "TPMT_SYM_DEF_OBJECT"),
            ),
            ((session_handle, resource.auth),),
            ("TPM2B_DATA", "TPM2B_PRIVATE", "TPM2B_ENCRYPTED_SECRET"),
        )

    def import_object(
        self,
        parent_handle,
        encryption_key,
        public,
        duplicate,
        sym_seed,
        symmetric,
        password,
    ):
        return self.command(
            TPM2_CC.Import,
            handles=(parent_handle,),
            fields=(
                (encryption_key, "TPM2B_DATA"),
                (public, "TPM2B_PUBLIC"),
                (duplicate, "TPM2B_PRIVATE"),
                (sym_seed, "TPM2B_ENCRYPTED_SECRET"),
                (symmetric, "TPMT_SYM_DEF_OBJECT"),
            ),
            auth_values=(password,),
            outputs=("TPM2B_PRIVATE",),
        )

    def rewrap(self, old_parent, new_parent, duplicate, name, sym_seed, password):
        return self.command(
            TPM2_CC.Rewrap,
            handles=(old_parent, new_parent),
            fields=(
                (duplicate, "TPM2B_PRIVATE"),
                (name, "TPM2B_NAME"),
                (sym_seed, "TPM2B_ENCRYPTED_SECRET"),
            ),
            auth_values=(password,),
            outputs=("TPM2B_PRIVATE", "TPM2B_ENCRYPTED_SECRET"),
        )

    def nv_change_auth_session(self, nv_index, new_auth, session_handle):
        resource = self.resources.get(int(nv_index))
        if resource is None:
            return False
        result = self._session_command(
            TPM2_CC.NV_ChangeAuth,
            (nv_index,),
            ((new_auth, "TPM2B_AUTH"),),
            ((session_handle, resource.auth),),
        )
        if result is not None:
            self.set_auth(nv_index, self._sized_bytes(new_auth))
        return result is not None

    def nv_undefine_space_special(
        self, nv_index, platform, policy_session, platform_password
    ):
        nv_resource = self.resources.get(int(nv_index))
        if nv_resource is None:
            return False
        result = self._session_command(
            TPM2_CC.NV_UndefineSpaceSpecial,
            (nv_index, platform),
            (),
            (
                (policy_session, nv_resource.auth),
                (ESYS_TR.PASSWORD, platform_password),
            ),
        )
        if result is not None:
            self.close_resource(nv_index)
        return result is not None

    def policy_nv(
        self,
        command_code,
        auth_handle,
        nv_index,
        policy_session,
        fields,
        raw,
        password,
    ):
        return (
            self.command(
                command_code,
                handles=(auth_handle, nv_index, policy_session),
                fields=fields,
                raw=raw,
                auth_values=(password,),
            )
            is not None
        )

    def policy_signed(
        self, auth_object, policy_session, nonce, cp_hash, policy_ref, expiration, auth
    ):
        return self.command(
            TPM2_CC.PolicySigned,
            handles=(auth_object, policy_session),
            fields=(
                (nonce, "TPM2B_NONCE"),
                (cp_hash, "TPM2B_DIGEST"),
                (policy_ref, "TPM2B_NONCE"),
            ),
            raw=struct.pack(">i", expiration) + marshal(auth, "TPMT_SIGNATURE"),
            outputs=("TPM2B_TIMEOUT", "TPMT_TK_AUTH"),
        )

    def policy_secret(
        self,
        auth_handle,
        policy_session,
        nonce,
        cp_hash,
        policy_ref,
        expiration,
        password,
    ):
        return self.command(
            TPM2_CC.PolicySecret,
            handles=(auth_handle, policy_session),
            fields=(
                (nonce, "TPM2B_NONCE"),
                (cp_hash, "TPM2B_DIGEST"),
                (policy_ref, "TPM2B_NONCE"),
            ),
            raw=struct.pack(">i", expiration),
            auth_values=(password,),
            outputs=("TPM2B_TIMEOUT", "TPMT_TK_AUTH"),
        )

    def _session_command(
        self, command_code, handles, fields, session_auths, outputs=()
    ):
        tpm_handles = tuple(self._resource_handle(handle) for handle in handles)
        if None in tpm_handles:
            return None
        parameters = b"".join(marshal(value, name) for value, name in fields)
        names = tuple(self.get_name(handle) for handle in handles)
        response = self.execute(
            command_code,
            parameters,
            handles=tpm_handles,
            session_auths=session_auths,
            handle_names=names,
        )
        if not outputs:
            if response:
                raise ValueError("TPM response has unexpected parameters")
            return ()
        return tuple(self._unmarshal_fields(response, *outputs))

    @staticmethod
    def _sized_bytes(value):
        return bytes(value.buffer[: value.size])

    def hmac_start(
        self, key, auth, hash_alg, password, *, command_code=TPM2_CC.HMAC_Start
    ):
        key_handle = self._resource_handle(key)
        if key_handle is None:
            return None
        request = marshal(auth, "TPM2B_AUTH") + int(hash_alg).to_bytes(2, "big")
        (sequence_handle,), parameters = self.execute(
            command_code,
            request,
            handles=(key_handle,),
            auth_values=(password,),
            response_handle_count=1,
        )
        if parameters:
            raise ValueError("TPM sequence-start response has unexpected parameters")
        self.register_resource(
            sequence_handle,
            sequence_handle,
            auth=self._sized_bytes(auth),
        )
        return sequence_handle

    def hash_sequence_start(self, auth, hash_alg):
        request = marshal(auth, "TPM2B_AUTH") + int(hash_alg).to_bytes(2, "big")
        (sequence_handle,), parameters = self.execute(
            TPM2_CC.HashSequenceStart,
            request,
            response_handle_count=1,
        )
        if parameters:
            raise ValueError("TPM sequence-start response has unexpected parameters")
        self.register_resource(
            sequence_handle,
            sequence_handle,
            auth=self._sized_bytes(auth),
        )
        return sequence_handle

    def sequence_update(self, sequence, buffer, password):
        result = self.command(
            TPM2_CC.SequenceUpdate,
            handles=(sequence,),
            fields=((buffer, "TPM2B_MAX_BUFFER"),),
            auth_values=(password,),
        )
        return result is not None

    def sequence_complete(self, sequence, buffer, hierarchy, password):
        result = self.command(
            TPM2_CC.SequenceComplete,
            handles=(sequence,),
            fields=((buffer, "TPM2B_MAX_BUFFER"),),
            raw=int(self._resource_handle(hierarchy)).to_bytes(4, "big"),
            auth_values=(password,),
            outputs=("TPM2B_DIGEST", "TPMT_TK_HASHCHECK"),
        )
        if result is not None:
            self.close_resource(sequence)
        return result

    def event_sequence_complete(
        self, pcr_handle, sequence, buffer, pcr_auth, sequence_auth
    ):
        result = self.command(
            TPM2_CC.EventSequenceComplete,
            handles=(pcr_handle, sequence),
            fields=((buffer, "TPM2B_MAX_BUFFER"),),
            auth_values=(pcr_auth, sequence_auth),
            outputs=("TPML_DIGEST_VALUES",),
        )
        if result is not None:
            self.close_resource(sequence)
        return result

    def pcr_extend(self, pcr_handle, digests, password):
        return (
            self.command(
                TPM2_CC.PCR_Extend,
                handles=(pcr_handle,),
                fields=((digests, "TPML_DIGEST_VALUES"),),
                auth_values=(password,),
            )
            is not None
        )

    def pcr_event(self, pcr_handle, event_data, password):
        return self.command(
            TPM2_CC.PCR_Event,
            handles=(pcr_handle,),
            fields=((event_data, "TPM2B_EVENT"),),
            auth_values=(password,),
            outputs=("TPML_DIGEST_VALUES",),
        )

    def pcr_reset(self, pcr_handle, password):
        return (
            self.command(
                TPM2_CC.PCR_Reset,
                handles=(pcr_handle,),
                auth_values=(password,),
            )
            is not None
        )

    def pcr_allocate(self, auth_handle, selection, password):
        hierarchy = self._resource_handle(auth_handle)
        if hierarchy is None:
            return None
        response = self.execute(
            TPM2_CC.PCR_Allocate,
            marshal(selection, "TPML_PCR_SELECTION"),
            handles=(hierarchy,),
            auth_values=(password,),
        )
        if len(response) != 13:
            raise ValueError("TPM PCR_Allocate response has an invalid size")
        return bool(response[0]), *struct.unpack(">III", response[1:])

    def encrypt_decrypt(self, key, decrypt, mode, iv, data, password, *, version=2):
        if version == 2:
            fields = ((data, "TPM2B_MAX_BUFFER"),)
            raw = bytes((bool(decrypt),)) + int(mode).to_bytes(2, "big")
            raw += marshal(iv, "TPM2B_IV")
            command_code = TPM2_CC.EncryptDecrypt2
        else:
            fields = ()
            raw = bytes((bool(decrypt),)) + int(mode).to_bytes(2, "big")
            raw += marshal(iv, "TPM2B_IV") + marshal(data, "TPM2B_MAX_BUFFER")
            command_code = TPM2_CC.EncryptDecrypt
        return self.command(
            command_code,
            handles=(key,),
            fields=fields,
            raw=raw,
            auth_values=(password,),
            outputs=("TPM2B_MAX_BUFFER", "TPM2B_IV"),
        )

    def read_public(self, esys_handle):
        resource = self.resources.get(int(esys_handle))
        tpm_handle = self._resource_handle(esys_handle)
        if tpm_handle is None:
            return None
        parameters = self.execute(TPM2_CC.ReadPublic, handles=(tpm_handle,))
        public, name, qualified_name = self._unmarshal_fields(
            parameters, "TPM2B_PUBLIC", "TPM2B_NAME", "TPM2B_NAME"
        )
        if resource is not None:
            resource.public = public
            resource.name = bytes(name.name[: name.size])
            resource.qualified_name = bytes(qualified_name.name[: qualified_name.size])
        return public, name, qualified_name

    def nv_read_public(self, esys_handle):
        resource = self.resources.get(int(esys_handle))
        tpm_handle = self._resource_handle(esys_handle)
        if tpm_handle is None:
            return None
        parameters = self.execute(TPM2_CC.NV_ReadPublic, handles=(tpm_handle,))
        public, name = self._unmarshal_fields(
            parameters, "TPM2B_NV_PUBLIC", "TPM2B_NAME"
        )
        if resource is not None:
            resource.public = public
            resource.name = bytes(name.name[: name.size])
        return public, name

    def nv_write(self, auth_handle, nv_index, data, offset, auth):
        handles = (
            self._resource_handle(auth_handle),
            self._resource_handle(nv_index),
        )
        if None in handles:
            return False
        parameters = marshal(data, "TPM2B_MAX_NV_BUFFER") + int(offset).to_bytes(
            2, "big"
        )
        self.execute(
            TPM2_CC.NV_Write,
            parameters,
            handles=handles,
            auth_values=(auth,),
        )
        return True

    def nv_define_space(self, auth_handle, auth, public, password):
        hierarchy = self._resource_handle(auth_handle)
        if hierarchy is None:
            return None
        parameters = marshal(auth, "TPM2B_AUTH") + marshal(public, "TPM2B_NV_PUBLIC")
        self.execute(
            TPM2_CC.NV_DefineSpace,
            parameters,
            handles=(hierarchy,),
            auth_values=(password,),
        )
        tpm_handle = int(public.nvPublic.nvIndex)
        auth_bytes = bytes(auth.buffer[: auth.size])
        return self.register_resource(tpm_handle, tpm_handle, auth=auth_bytes)

    def nv_undefine_space(self, auth_handle, nv_index, password):
        handles = (
            self._resource_handle(auth_handle),
            self._resource_handle(nv_index),
        )
        if None in handles:
            return False
        self.execute(
            TPM2_CC.NV_UndefineSpace,
            handles=handles,
            auth_values=(password,),
        )
        self.close_resource(nv_index)
        return True

    def nv_increment(self, auth_handle, nv_index, password):
        return self._nv_mutate(
            TPM2_CC.NV_Increment, auth_handle, nv_index, b"", password
        )

    def nv_extend(self, auth_handle, nv_index, data, password):
        return self._nv_mutate(
            TPM2_CC.NV_Extend,
            auth_handle,
            nv_index,
            marshal(data, "TPM2B_MAX_NV_BUFFER"),
            password,
        )

    def nv_set_bits(self, auth_handle, nv_index, bits, password):
        return self._nv_mutate(
            TPM2_CC.NV_SetBits,
            auth_handle,
            nv_index,
            int(bits).to_bytes(8, "big"),
            password,
        )

    def nv_write_lock(self, auth_handle, nv_index, password):
        return self._nv_mutate(
            TPM2_CC.NV_WriteLock, auth_handle, nv_index, b"", password
        )

    def nv_read_lock(self, auth_handle, nv_index, password):
        return self._nv_mutate(
            TPM2_CC.NV_ReadLock, auth_handle, nv_index, b"", password
        )

    def _nv_mutate(self, command_code, auth_handle, nv_index, parameters, password):
        handles = (
            self._resource_handle(auth_handle),
            self._resource_handle(nv_index),
        )
        if None in handles:
            return False
        self.execute(
            command_code,
            parameters,
            handles=handles,
            auth_values=(password,),
        )
        self.invalidate_name(nv_index)
        return True

    def nv_global_write_lock(self, auth_handle, password):
        handle = self._resource_handle(auth_handle)
        if handle is None:
            return False
        self.execute(
            TPM2_CC.NV_GlobalWriteLock,
            handles=(handle,),
            auth_values=(password,),
        )
        return True

    def nv_change_auth(self, nv_index, new_auth, password):
        handle = self._resource_handle(nv_index)
        if handle is None:
            return False
        self.execute(
            TPM2_CC.NV_ChangeAuth,
            marshal(new_auth, "TPM2B_AUTH"),
            handles=(handle,),
            auth_values=(password,),
        )
        self.set_auth(nv_index, new_auth)
        return True

    def nv_read(self, auth_handle, nv_index, size, offset, auth):
        handles = (
            self._resource_handle(auth_handle),
            self._resource_handle(nv_index),
        )
        if None in handles:
            return None
        parameters = struct.pack(">HH", int(size), int(offset))
        response = self.execute(
            TPM2_CC.NV_Read,
            parameters,
            handles=handles,
            auth_values=(auth,),
        )
        (data,) = self._unmarshal_fields(response, "TPM2B_MAX_NV_BUFFER")
        return data

    def nv_certify(
        self, sign_handle, auth_handle, nv_index, data, scheme, size, offset, auths
    ):
        return self.command(
            TPM2_CC.NV_Certify,
            handles=(sign_handle, auth_handle, nv_index),
            fields=((data, "TPM2B_DATA"), (scheme, "TPMT_SIG_SCHEME")),
            raw=struct.pack(">HH", size, offset),
            auth_values=auths,
            outputs=("TPM2B_ATTEST", "TPMT_SIGNATURE"),
        )

    def get_name(self, esys_handle):
        if int(esys_handle) in self.closed_handles:
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)
        resource = self.resources.get(int(esys_handle))
        if resource is None:
            tpm_handle = int(esys_handle)
            handle_type = tpm_handle >> TPM2_HR.SHIFT
            if handle_type == TPM2_HT.NV_INDEX:
                _, name = self.nv_read_public(esys_handle)
                return bytes(name.name[: name.size])
            if handle_type in (TPM2_HT.TRANSIENT, TPM2_HT.PERSISTENT):
                _, name, _ = self.read_public(esys_handle)
                return bytes(name.name[: name.size])
            return tpm_handle.to_bytes(4, "big")
        if not resource.name:
            handle_type = resource.tpm_handle >> TPM2_HR.SHIFT
            if handle_type == TPM2_HT.NV_INDEX:
                self.nv_read_public(esys_handle)
            elif handle_type in (TPM2_HT.TRANSIENT, TPM2_HT.PERSISTENT):
                self.read_public(esys_handle)
            else:
                resource.name = resource.tpm_handle.to_bytes(4, "big")
        return resource.name

    def invalidate_name(self, esys_handle):
        resource = self.resources.get(int(esys_handle))
        if resource is not None:
            resource.name = b""
            resource.public = None

    def _resource_handle(self, esys_handle):
        if int(esys_handle) in self.closed_handles:
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)
        resource = self.resources.get(int(esys_handle))
        if resource is not None:
            return resource.tpm_handle
        if int(esys_handle) not in (
            int(ESYS_TR.NONE),
            int(ESYS_TR.PASSWORD),
        ):
            return int(esys_handle)
        return None

    def context_save(self, esys_handle):
        resource = self.resources.get(int(esys_handle))
        tpm_handle = self._resource_handle(esys_handle)
        if resource is None or tpm_handle is None:
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)
        parameters = self.execute(TPM2_CC.ContextSave, handles=(tpm_handle,))
        context, consumed = unmarshal(parameters, "TPMS_CONTEXT")
        if consumed != len(parameters):
            raise ValueError("TPM ContextSave response has trailing data")
        key = marshal(context, "TPMS_CONTEXT")
        self._saved_contexts[key] = copy.deepcopy(resource)
        if isinstance(resource, Session):
            self.close_resource(esys_handle)
        return context

    def context_load(self, context):
        encoded = marshal(context, "TPMS_CONTEXT")
        (loaded_handle,), parameters = self.execute(
            TPM2_CC.ContextLoad,
            encoded,
            response_handle_count=1,
        )
        if parameters:
            raise ValueError("TPM ContextLoad response has unexpected parameters")
        saved = self._saved_contexts.get(encoded)
        metadata = {}
        if saved is not None:
            metadata = copy.deepcopy(saved.__dict__)
            metadata.pop("esys_handle", None)
            metadata.pop("tpm_handle", None)
        self.register_resource(
            loaded_handle,
            loaded_handle,
            session=isinstance(saved, Session),
            **metadata,
        )
        return loaded_handle

    def serialize_resource(self, esys_handle):
        resource = self.resources.get(int(esys_handle))
        if resource is None:
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)
        if (
            resource.tpm_handle >> TPM2_HR.SHIFT == TPM2_HT.PERSISTENT
            and resource.public is not None
        ):
            return (
                int(resource.tpm_handle).to_bytes(4, "big")
                + len(resource.name).to_bytes(2, "big")
                + resource.name
                + int(1).to_bytes(4, "big")
                + marshal(resource.public, "TPM2B_PUBLIC")
            )
        return (
            b"PYTR\x01"
            + int(resource.tpm_handle).to_bytes(4, "big")
            + len(resource.name).to_bytes(2, "big")
            + resource.name
            + len(resource.qualified_name).to_bytes(2, "big")
            + resource.qualified_name
        )

    def deserialize_resource(self, data):
        if len(data) >= 10 and data[0] == TPM2_HT.PERSISTENT:
            try:
                tpm_handle = int.from_bytes(data[:4], "big")
                name, name_size = unmarshal(data[4:], "TPM2B_NAME")
                offset = 4 + name_size
                if int.from_bytes(data[offset : offset + 4], "big") != 1:
                    raise ValueError("unsupported ESYS resource type")
                offset += 4
                public, public_size = unmarshal(data[offset:], "TPM2B_PUBLIC")
                if offset + public_size != len(data):
                    raise ValueError("trailing ESYS resource data")
            except (TypeError, ValueError, IndexError):
                raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_VALUE) from None
            esys_handle = self._next_esys_handle
            self._next_esys_handle += 1
            self.register_resource(
                esys_handle,
                tpm_handle,
                name=bytes(name.name[: name.size]),
                qualified_name=bytes(name.name[: name.size]),
                public=public,
            )
            return esys_handle

        if len(data) < 13 or not data.startswith(b"PYTR\x01"):
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_VALUE)
        offset = 5
        tpm_handle = int.from_bytes(data[offset : offset + 4], "big")
        offset += 4
        name_size = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        name = data[offset : offset + name_size]
        offset += name_size
        if len(data) < offset + 2:
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_VALUE)
        qualified_size = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        qualified_name = data[offset : offset + qualified_size]
        offset += qualified_size
        if (
            offset != len(data)
            or len(name) != name_size
            or len(qualified_name) != qualified_size
        ):
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_VALUE)
        esys_handle = self._next_esys_handle
        self._next_esys_handle += 1
        self.register_resource(
            esys_handle,
            tpm_handle,
            name=name,
            qualified_name=qualified_name,
        )
        return esys_handle

    def policy_auth_value(self, esys_handle):
        tpm_handle = self._resource_handle(esys_handle)
        if tpm_handle is None:
            return False
        self.execute(TPM2_CC.PolicyAuthValue, handles=(tpm_handle,))
        session = self.resources.get(int(esys_handle))
        if isinstance(session, Session):
            session.metadata["auth_value"] = True
        return True

    def policy_password(self, esys_handle):
        tpm_handle = self._resource_handle(esys_handle)
        if tpm_handle is None:
            return False
        self.execute(TPM2_CC.PolicyPassword, handles=(tpm_handle,))
        return True

    def policy_command(self, command_code, esys_handle, parameters=b""):
        tpm_handle = self._resource_handle(esys_handle)
        if tpm_handle is None:
            return False
        response = self.execute(command_code, parameters, handles=(tpm_handle,))
        if response:
            raise ValueError("TPM policy response has unexpected parameters")
        return True

    def policy_fields(self, command_code, esys_handle, fields=(), raw=b""):
        parameters = b"".join(marshal(value, name) for value, name in fields)
        return self.policy_command(command_code, esys_handle, parameters + raw)

    def policy_get_digest(self, esys_handle):
        tpm_handle = self._resource_handle(esys_handle)
        if tpm_handle is None:
            return None
        session = self.resources.get(int(esys_handle))
        if isinstance(session, Session) and session.metadata.get("policy_override"):
            return unmarshal(
                len(session.policy_digest).to_bytes(2, "big") + session.policy_digest,
                "TPM2B_DIGEST",
            )[0]
        parameters = self.execute(TPM2_CC.PolicyGetDigest, handles=(tpm_handle,))
        value, consumed = unmarshal(parameters, "TPM2B_DIGEST")
        if consumed != len(parameters):
            raise ValueError("TPM PolicyGetDigest response has trailing data")
        return value

    def flush_context(self, esys_handle):
        tpm_handle = self._resource_handle(esys_handle)
        if tpm_handle is None:
            return False
        self.execute(TPM2_CC.FlushContext, handles=(tpm_handle,))
        self.close_resource(esys_handle)
        return True

    def register_resource(self, esys_handle, tpm_handle, **metadata):
        resource_type = Session if metadata.pop("session", False) else Resource
        resource = resource_type(int(esys_handle), int(tpm_handle), **metadata)
        self.resources[int(esys_handle)] = resource
        self.closed_handles.discard(int(esys_handle))
        return resource

    def close_resource(self, esys_handle):
        self.resources.pop(int(esys_handle), None)
        self.closed_handles.add(int(esys_handle))

    def set_auth(self, esys_handle, auth):
        resource = self.resources.get(int(esys_handle))
        if resource is not None:
            resource.auth = auth.encode() if isinstance(auth, str) else bytes(auth)

    def get_tpm_handle(self, esys_handle):
        resource = self.resources.get(int(esys_handle))
        return None if resource is None else resource.tpm_handle

    def set_session_attributes(self, esys_handle, attributes, mask=0xFF):
        session = self.resources.get(int(esys_handle))
        if not isinstance(session, Session):
            return False
        session.attributes = (session.attributes & ~int(mask)) | (
            int(attributes) & int(mask)
        )
        session.attributes = int(TPMA_SESSION(session.attributes))
        return True

    def get_session_attributes(self, esys_handle):
        session = self.resources.get(int(esys_handle))
        return session.attributes if isinstance(session, Session) else None

    def get_session_nonce(self, esys_handle) -> TPM2B_NONCE:
        session = self.resources.get(int(esys_handle))
        if not isinstance(session, Session):
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)
        return TPM2B_NONCE(session.nonce_tpm)

    def close(self):
        self.resources.clear()
        self.closed_handles.clear()
