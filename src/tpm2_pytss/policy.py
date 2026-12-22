# SPDX-License-Identifier: BSD-2

"""TCG policy calculation and execution implemented in Python."""

from enum import Enum
from typing import Callable, Union

from .constants import ESYS_TR, TPM2_ALG
from .ESAPI import ESAPI
from .internal.policy import _policy
from .types import TPM2B_DIGEST


class policy_cb_types(Enum):
    """Policy callback types."""

    CALC_PCR = 0
    CALC_NAME = 1
    CALC_PUBLIC = 2
    CALC_NVPUBLIC = 3
    EXEC_AUTH = 4
    EXEC_POLSEL = 5
    EXEC_SIGN = 6
    EXEC_POLAUTH = 7
    EXEC_POLAUTHNV = 8
    EXEC_POLDUP = 9
    EXEC_POLACTION = 10


class policy:
    """A calculated or executable TCG JSON policy."""

    def __init__(self, policy: Union[bytes, str], hash_alg: TPM2_ALG):
        if isinstance(policy, str):
            policy = policy.encode()
        self._policy = policy
        self._hash_alg = hash_alg
        self._ctx = _policy(policy, hash_alg)

    def __enter__(self):
        return self

    def __exit__(self, _type, value, traceback):
        self.close()

    def close(self):
        self._ctx = None

    @property
    def policy(self) -> bytes:
        return self._policy

    @property
    def hash_alg(self) -> TPM2_ALG:
        return self._hash_alg

    def set_callback(
        self, callback_type: policy_cb_types, callback: Union[None, Callable]
    ):
        if not isinstance(callback_type, policy_cb_types):
            raise ValueError(f"unsupported callback type {callback_type}")
        self._ctx.set_callback(callback_type.value, callback)

    def execute(self, esys_ctx: ESAPI, session: ESYS_TR):
        if not self._ctx.execute(esys_ctx, session):
            raise NotImplementedError("this policy element is not implemented")

    def calculate(self):
        if not self._ctx.calculate():
            raise NotImplementedError("this policy element is not implemented")

    def get_calculated_json(self) -> bytes:
        if self._ctx.calculated is None:
            raise NotImplementedError("this policy element is not implemented")
        return self._ctx.calculated_json()

    @property
    def description(self) -> bytes:
        if not self._ctx.supported:
            raise NotImplementedError("this policy element is not implemented")
        return self._ctx.description

    def get_calculated_digest(self) -> TPM2B_DIGEST:
        if self._ctx.digest is None:
            raise NotImplementedError("this policy element is not implemented")
        return TPM2B_DIGEST(self._ctx.digest)
