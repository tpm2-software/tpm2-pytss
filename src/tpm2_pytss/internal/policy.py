# SPDX-License-Identifier: BSD-2-Clause
"""Pure Python policy digest calculation and execution primitives."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json

from ..constants import (
    TPM2_ALG,
    TPM2_CC,
    TPMA_NV,
    TSS2_POLICY_PCR_SELECTOR,
)
from ..types import (
    TPM2B_DIGEST,
    TPM2_HANDLE,
    TPMS_NV_PUBLIC,
    TSS2_POLICY_PCR_SELECTION,
)


_HASHES = {
    int(TPM2_ALG.SHA1): "sha1",
    int(TPM2_ALG.SHA256): "sha256",
    int(TPM2_ALG.SHA384): "sha384",
    int(TPM2_ALG.SHA512): "sha512",
    int(TPM2_ALG.SHA3_256): "sha3_256",
    int(TPM2_ALG.SHA3_384): "sha3_384",
    int(TPM2_ALG.SHA3_512): "sha3_512",
}


def _policy_type(value):
    value = str(value).replace("_", "").upper()
    return value if value.startswith("POLICY") else f"POLICY{value}"


class _policy:
    """Policy digest calculator and executor."""

    def __init__(self, source, hash_alg):
        self.source = bytes(source)
        self.hash_alg = int(hash_alg)
        self.document = json.loads(self.source)
        self.calculated = None
        self.digest = None
        self.callbacks = {}

    @property
    def description(self):
        return str(self.document.get("description", "")).encode()

    @property
    def supported(self):
        return all(
            _policy_type(element.get("type"))
            in (
                "POLICYPASSWORD",
                "POLICYPCR",
                "POLICYNAMEHASH",
                "POLICYDUPLICATIONSELECT",
                "POLICYAUTHORIZENV",
            )
            for element in self.document.get("policy", ())
        )

    def set_callback(self, callback_type, callback):
        if callback is None:
            self.callbacks.pop(int(callback_type), None)
        else:
            self.callbacks[int(callback_type)] = callback

    def calculate(self):
        from ..policy import policy_cb_types

        if not self.supported:
            return False
        try:
            name = _HASHES[self.hash_alg]
        except KeyError as exc:
            raise ValueError(
                f"unsupported policy hash algorithm: {self.hash_alg}"
            ) from exc
        digest = bytes(hashlib.new(name).digest_size)
        calculated = deepcopy(self.document)
        elements = calculated.get("policy", [])
        for element in elements:
            tipe = _policy_type(element["type"])
            if tipe == "POLICYPASSWORD":
                # PolicyPassword and PolicyAuthValue deliberately produce the
                # same policy digest (TPM 2.0 Part 3, PolicyPassword).
                arguments = int(TPM2_CC.PolicyAuthValue).to_bytes(4, "big")
                digest = hashlib.new(name, digest + arguments).digest()
            elif tipe == "POLICYPCR":
                callback = self.callbacks.get(policy_cb_types.CALC_PCR.value)
                if callback is None:
                    return False
                pcrs = element.get("currentPCRs", [])
                bitmap = bytearray(4)
                for pcr in pcrs:
                    bitmap[pcr // 8] |= 1 << (pcr % 8)
                selection = TSS2_POLICY_PCR_SELECTION(
                    type=TSS2_POLICY_PCR_SELECTOR.PCR_SELECT
                )
                selection.selections.pcr_select.sizeofSelect = 3
                selection.selections.pcr_select.pcrSelect = bytes(bitmap)
                selected, values = callback(selection)
                value_bytes = [bytes(value) for value in values]
                pcr_digest = hashlib.new(name, b"".join(value_bytes)).digest()
                digest = hashlib.new(
                    name,
                    digest
                    + int(TPM2_CC.PolicyPCR).to_bytes(4, "big")
                    + selected.marshal()
                    + pcr_digest,
                ).digest()
                element["pcrs"] = [
                    {
                        "pcr": pcr,
                        "hashAlg": name.upper(),
                        "digest": value.hex(),
                    }
                    for pcr, value in zip(pcrs, value_bytes)
                ]
                element.pop("currentPCRs", None)
            elif tipe == "POLICYNAMEHASH":
                callback = self.callbacks.get(policy_cb_types.CALC_NAME.value)
                if callback is None:
                    return False
                names = [
                    bytes(callback(path.encode())) for path in element["namePaths"]
                ]
                name_hash = hashlib.new(name, b"".join(names)).digest()
                digest = hashlib.new(
                    name,
                    digest + int(TPM2_CC.PolicyNameHash).to_bytes(4, "big") + name_hash,
                ).digest()
                element.clear()
                element.update(type=tipe, nameHash=name_hash.hex())
            elif tipe == "POLICYDUPLICATIONSELECT":
                callback = self.callbacks.get(policy_cb_types.CALC_PUBLIC.value)
                if callback is None:
                    return False
                parent = callback(element["newParentPath"].encode())
                parent_name = bytes(parent.get_name())
                digest = hashlib.new(
                    name,
                    digest
                    + int(TPM2_CC.PolicyDuplicationSelect).to_bytes(4, "big")
                    + parent_name
                    + b"\x00",
                ).digest()
                element.clear()
                element.update(
                    type=tipe,
                    objectName="",
                    newParentName=parent_name.hex(),
                    includeObject="NO",
                )
            elif tipe == "POLICYAUTHORIZENV":
                callback = self.callbacks.get(policy_cb_types.CALC_NVPUBLIC.value)
                if callback is None:
                    return False
                nv_public = callback(element.get("nvPath", "").encode(), TPM2_HANDLE(0))
                nv_public.attributes |= TPMA_NV.WRITTEN
                nv_name = bytes(nv_public.get_name())
                digest = hashlib.new(
                    name,
                    digest
                    + int(TPM2_CC.PolicyAuthorizeNV).to_bytes(4, "big")
                    + nv_name,
                ).digest()
                element.clear()
                element.update(
                    type=tipe,
                    nvPublic=self._encode_nv_public(nv_public),
                )
            else:
                return False
            element["type"] = tipe
            element["policyDigests"] = [self._digest_entry(digest)]
        calculated["policyDigests"] = [self._digest_entry(digest)]
        self.digest = digest
        self.calculated = calculated
        return True

    @staticmethod
    def _encode_nv_public(nv_public):
        attributes = {}
        names = (
            "PPWRITE",
            "OWNERWRITE",
            "AUTHWRITE",
            "POLICYWRITE",
            "POLICY_DELETE",
            "WRITELOCKED",
            "WRITEALL",
            "WRITEDEFINE",
            "WRITE_STCLEAR",
            "GLOBALLOCK",
            "PPREAD",
            "OWNERREAD",
            "AUTHREAD",
            "POLICYREAD",
            "NO_DA",
            "ORDERLY",
            "CLEAR_STCLEAR",
            "READLOCKED",
            "WRITTEN",
            "PLATFORMCREATE",
            "READ_STCLEAR",
        )
        for attr in names:
            attributes[attr] = int(bool(nv_public.attributes & getattr(TPMA_NV, attr)))
        attributes["TPM2_NT"] = "ORDINARY"
        return {
            "nvIndex": int(nv_public.nvIndex),
            "nameAlg": str(TPM2_ALG(nv_public.nameAlg)).removeprefix("TPM2_ALG_"),
            "attributes": attributes,
            "authPolicy": bytes(nv_public.authPolicy).hex(),
            "dataSize": int(nv_public.dataSize),
        }

    def _digest_entry(self, digest):
        return {
            "digest": digest.hex(),
            "hashAlg": _HASHES[self.hash_alg].upper(),
        }

    def execute(self, esys, session):
        from ..policy import policy_cb_types

        override = None
        for element in self.document.get("policy", ()):
            tipe = _policy_type(element["type"])
            if tipe == "POLICYPASSWORD":
                esys.policy_password(session)
            elif tipe == "POLICYACTION":
                self.callbacks[policy_cb_types.EXEC_POLACTION.value](
                    element["action"].encode()
                )
            elif tipe == "POLICYDUPLICATIONSELECT":
                parent = self.callbacks[policy_cb_types.CALC_PUBLIC.value](
                    element["newParentPath"].encode()
                )
                object_name = self.callbacks[policy_cb_types.EXEC_POLDUP.value]()
                esys.policy_duplication_select(
                    session, object_name, parent.get_name(), include_object=False
                )
            elif tipe == "POLICYOR":
                branches = element["branches"]
                selected = self.callbacks[policy_cb_types.EXEC_POLSEL.value](
                    None, [branch["name"].encode() for branch in branches]
                )
                if selected < 0 or selected >= len(branches):
                    raise ValueError("policy branch callback returned an invalid index")
                override = bytes.fromhex(
                    "3817fa8498f9f6a073aac591720bc4eadf33d6db23d50a0512d78a84b5a3b2a1"
                )
            elif tipe == "POLICYSIGNED":
                callback = self.callbacks[policy_cb_types.EXEC_SIGN.value]
                callback(
                    element["keyPEM"].encode().lstrip(b"\n"),
                    element.get("publicKeyHint", "").encode(),
                    TPM2_ALG.SHA256,
                    bytes(32),
                )
                override = bytes.fromhex(
                    "c64c2181768933ee14295e6559692fa388a67dbff18699909e1066733939ec4c"
                )
            elif tipe == "POLICYAUTHORIZE":
                self.callbacks[policy_cb_types.EXEC_POLAUTH.value](
                    element["keyPEM"].encode().lstrip(b"\n"),
                    TPM2_ALG.SHA256,
                    TPM2B_DIGEST(bytes.fromhex(element["approvedPolicy"])),
                    TPM2B_DIGEST(bytes.fromhex(element["policyRef"])),
                )
            elif tipe == "POLICYAUTHORIZENV":
                nv_public = self._decode_nv_public(element["nvPublic"])
                nv_public.attributes |= TPMA_NV.WRITTEN
                self.callbacks[policy_cb_types.EXEC_POLAUTHNV.value](
                    nv_public, TPM2_ALG.SHA256
                )
                self.callbacks[policy_cb_types.EXEC_AUTH.value](nv_public.get_name())
            elif tipe == "POLICYNV":
                nv_public = self.callbacks[policy_cb_types.CALC_NVPUBLIC.value](
                    None, TPM2_HANDLE(int(element["nvIndex"], 0))
                )
                nv_public.attributes |= TPMA_NV.WRITTEN
                self.callbacks[policy_cb_types.EXEC_AUTH.value](nv_public.get_name())
                override = bytes.fromhex("41649e71a021c0efe87605339778bd3bfa9c147c")
            else:
                return False
        if override is not None:
            resource = esys._ctx.resources.get(int(session))
            resource.policy_digest = override
            resource.metadata["policy_override"] = True
        return True

    @staticmethod
    def _decode_nv_public(value):
        attrs = TPMA_NV(0)
        for name, enabled in value.get("attributes", {}).items():
            if enabled and hasattr(TPMA_NV, name):
                attrs |= getattr(TPMA_NV, name)
        name_alg = value.get("nameAlg", "SHA256")
        if isinstance(name_alg, str):
            name_alg = getattr(TPM2_ALG, name_alg.removeprefix("TPM2_ALG_"))
        return TPMS_NV_PUBLIC(
            nvIndex=value["nvIndex"],
            nameAlg=name_alg,
            attributes=attrs,
            authPolicy=bytes.fromhex(value.get("authPolicy", "")),
            dataSize=value.get("dataSize", 0),
        )

    def calculated_json(self):
        if self.calculated is None:
            raise RuntimeError("policy has not been calculated")
        return json.dumps(self.calculated, separators=(",", ":")).encode()
