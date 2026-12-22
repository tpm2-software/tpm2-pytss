# SPDX-License-Identifier: BSD-2

from .types import *
from .internal.esapi import _ESAPI
from .constants import *
from .internal.utils import (
    _check_friendly_int,
)
from .TCTI import TCTI
from .TCTILdr import TCTILdr
from .TSS2_Exception import TSS2_Exception

import struct
from functools import wraps
from typing import List, Optional, Tuple, Union

_DEFAULT_LOAD_BLOB_SELECTOR = FAPI_ESYSBLOB.CONTEXTLOAD


def _unsupported(command):
    raise NotImplementedError(f"{command} is not implemented by the Python ESAPI")


def _require_result(result, command):
    if result is None:
        _unsupported(command)


def _get_value(value, expected, varname, allow_none=False, *args, **kwargs):
    tname = expected.__name__

    if value is None and allow_none:
        return None
    elif value is None:
        raise TypeError(f"expected {varname} to be {tname}, got None")

    vname = type(value).__name__
    parse_method = getattr(expected, "parse", None)
    if isinstance(value, (bytes, str)) and issubclass(expected, TPM2B_SIMPLE_OBJECT):
        return expected(value)
    elif isinstance(value, str) and parse_method and callable(parse_method):
        return expected.parse(value, *args, **kwargs)
    elif issubclass(expected, TPML_OBJECT) and isinstance(value, list):
        return expected(value)
    elif not isinstance(value, expected):
        raise TypeError(f"expected {varname} to be {tname}, got {vname}")

    return value


def _check_handle_type(handle, varname, expected=None):
    if not isinstance(handle, ESYS_TR):
        raise TypeError(f"expected {varname} to be type ESYS_TR, got {type(handle)}")

    if expected is not None and handle not in expected:
        if len(expected) > 1:
            msg = f"expected {varname} to be one of {','.join([ESYS_TR.to_string(x) for x in expected])}, got {ESYS_TR.to_string(handle)}"
        else:
            msg = f"expected {varname} to be {ESYS_TR.to_string(expected[0])}, got {ESYS_TR.to_string(handle)}"

        raise ValueError(msg)


def _check_session_types(session1, session2, session3):
    for index, session in enumerate((session1, session2, session3), 1):
        _check_handle_type(session, f"session{index}")


def _requires_open(method):
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        if self.closed:
            raise ValueError("ESAPI context is closed")
        return method(self, *args, **kwargs)

    return wrapper


class ESAPI:
    """Initialize an ESAPI object for further use.

    Initialize an ESAPI object that holds all the state and metadata information
    during an interaction with the TPM.
    The pure Python implementation requires an explicit TCTI object or a
    tpm2-tools-style TCTI configuration string.

    Args:
        tcti (Union[TCTI, str]): The TCTI context used to connect to the TPM.
          This is established using TCTILdr or a tpm2-tools style --tcti string in the format
          of <tcti-name>:<tcti-conf> where :<tcti-conf> is optional. Defaults to None.

    Returns:
        An instance of the ESAPI class.

    Raises:
        TypeError: If the TCTI is an invalid type.
        TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.
        RuntimeError: If a TCTI config string is not in name:conf or name format.

    This class implements the TCG defined Enhanced System API in Python see Notes below.

    Note that since the TCG has no specification on the ESAPI Python interface, liberties were taken to make
    use of features in Python not found in C. While the API is very similar to the C API, it is not an exact
    match and, hopefully, will be simpler to use.

    The specification for the C library can be found at:
      - https://trustedcomputinggroup.org/resource/tcg-tss-2-0-enhanced-system-api-esapi-specification/

    C Function: Esys_Initialize
    """

    def __init__(self, tcti: Union[TCTI, str, None] = None):

        if not isinstance(tcti, (TCTI, type(None), str)):
            raise TypeError(
                f"Expected tcti to be type TCTI, str or None, got {type(tcti)}"
            )

        self._owns_tcti = False

        # support tpm2-tools style tcti strings
        if isinstance(tcti, str):
            self._owns_tcti = True
            tcti = TCTILdr.parse(tcti)

        self._tcti: Optional[TCTI] = tcti
        transport = None if tcti is None else getattr(tcti, "_transport", None)
        if transport is None:
            raise RuntimeError(
                "the pure Python ESAPI implementation requires an explicit Python TCTI"
            )
        self._ctx: Optional[_ESAPI] = _ESAPI(transport)

    def _pure_password_command(self, command_code, handle, sessions, parameters=b""):
        password = self._ctx.password_auth(handle, sessions)
        if password is None:
            return False
        result = self._ctx.hierarchy_command(command_code, handle, parameters, password)
        return result is not None

    def _password_auth(self, command, handle, sessions):
        password = self._ctx.password_auth(handle, sessions)
        if password is None:
            _unsupported(command)
        return password

    def _password_auths(self, command, handles, sessions):
        passwords = self._ctx.password_auths(handles, sessions)
        if passwords is None:
            _unsupported(command)
        return passwords

    def _pure_policy_command(
        self, command_code, policy_session, sessions, fields=(), raw=b""
    ):
        if any(session != ESYS_TR.NONE for session in sessions):
            return False
        return self._ctx.policy_fields(
            command_code, policy_session, fields=fields, raw=raw
        )

    @_requires_open
    def __enter__(self):
        return self

    def __exit__(self, _type, value, traceback) -> None:
        self.close()

    #
    # Close is used over tying this to the memory life cycle as __del__ means the GC has control
    # over when the underlying TCTI is free'd. Which could cause blocking from other ESAPI contexts
    # to the TPM.
    #
    def close(self) -> None:
        """Finalize an ESAPI Instance

        After interactions with the TPM the context holding the metadata needs to be
        freed. Since additional internal memory allocations may have happened during
        use of the context, it needs to be finalized correctly.

        C Function: Esys_Finalize
        """
        if self._ctx is not None:
            self._ctx.close()
            self._ctx = None
        if self._owns_tcti and self._tcti is not None:
            self._tcti.close()
        self._tcti = None

    @property
    def closed(self) -> bool:
        """Whether the ESAPI context has been finalized."""
        return self._ctx is None

    def is_closed(self) -> bool:
        """Compatibility alias for :attr:`closed`.

        Returns:
            True is the ESAPI context is finalized else False.
        """
        return self.closed

    def get_tcti(self) -> Optional[TCTI]:
        """Return the used TCTI context.

        If a TCTI was passed into Esys_Initialize then this tcti context is
        return. If None was passed in, then None will be returned.
        This function is useful before Esys_Finalize to retrieve the tcti context and
        perform a clean Tss2_Tcti_Finalize.

        Returns:
            A TCTI or None if None was passed to the ESAPI constructor.
        """
        return self._tcti

    @property
    def tcti(self) -> Optional[TCTI]:
        """Same as get_tcti()"""
        return self.get_tcti()

    @_requires_open
    def tr_from_tpmpublic(
        self,
        handle: TPM2_HANDLE,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Creation of an ESYS_TR object from TPM metadata.

        This function can be used to create ESYS_TR object for Tpm Resources that are
        not created or loaded (e.g. using ESys_CreatePrimary or ESys_Load) but
        pre-exist inside the TPM. Examples are NV-Indices or persistent object.

        Since man in the middle attacks should be prevented as much as possible it is
        recommended to pass a session.

        Note: For PCRs and hierarchies, please use the global ESYS_TR identifiers.

        Note: If a session is provided the TPM is queried for the metadata twice.
        First without a session to retrieve some metadata then with the session where
        this metadata is used in the session HMAC calculation and thereby verified.

        Args:
            handle (TPM2_HANDLE): The handle of the TPM object to represent as ESYS_TR.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Returns:
            The newly created ESYS_TR metadata object.

        Raises:
            TypeError: If a type is not expected.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TR_FromTPMPublic
        """

        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.from_tpm_public(handle)
            return ESYS_TR(result, ectx=self)

        _unsupported("tr_from_tpmpublic")

    @_requires_open
    def tr_close(self, esys_handle: ESYS_TR) -> None:
        """Close an ESYS_TR without removing it from the TPM.

        This function deletes an ESYS_TR object from an ESYS_CONTEXT without deleting
        it from the TPM. This is useful for NV-Indices or persistent keys, after
        ESAPI.tr_serialize has been called. Transient objects should be deleted using
        ESAPI.flush_context.

        Args:
            esys_handle (ESYS_TR): The ESYS_TR metadata object to be deleted from ESAPI.

        Raises:
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TR_Close
        """

        _check_handle_type(esys_handle, "esys_handle")
        self._ctx.close_resource(esys_handle)

    @_requires_open
    def tr_set_auth(
        self, esys_handle: ESYS_TR, auth_value: Union[TPM2B_AUTH, bytes, str, None]
    ) -> None:
        """Set the authorization value of an ESYS_TR.

        Authorization values are associated with ESYS_TR Tpm Resource object. They
        are then picked up whenever an authorization is needed.

        Note: The authorization value is not stored in the metadata during
        tr_serialize. Therefore tr_set_auth needs to be called again after
        every tr_deserialize.

        Args:
            esys_handle (ESYS_TR): The ESYS_TR for which to set the auth_value value.
            auth_value (Union[TPM2B_AUTH, bytes, str, None]): The auth_value value to set for the ESYS_TR or None to zero.
                Defaults to None.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TR_SetAuth
        """

        _check_handle_type(esys_handle, "esys_handle")

        if auth_value is None:
            auth_value = TPM2B_AUTH()

        _get_value(auth_value, TPM2B_AUTH, "auth_value")
        self._ctx.set_auth(esys_handle, auth_value)

    @_requires_open
    def tr_get_name(self, handle: ESYS_TR) -> TPM2B_NAME:
        """Retrieve the TPM public name of an Esys_TR object.

        Some operations (i.e. Esys_PolicyNameHash) require the name of a TPM object
        to be passed. Esys_TR_GetName provides this name to the caller.

        Args:
            handle (ESYS_TR): The ESYS_TR for which to get the name value.

        Returns:
            A TPM2B_NAME containing the name of the object referenced in the esys_handle.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TR_GetName
        """
        _check_handle_type(handle, "handle")

        return TPM2B_NAME(self._ctx.get_name(handle))

    @_requires_open
    def startup(self, startup_type: TPM2_SU) -> None:
        """Invoke the TPM2_Startup command.

        This function invokes the TPM2_Startup command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            startup_type (TPM2_SU): TPM2_SU_CLEAR or TPM2_SU_STATE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_Startup

        TPM Command: TPM2_Startup
        """
        _check_friendly_int(startup_type, "startup_type", TPM2_SU)

        self._ctx.startup(startup_type)

    @_requires_open
    def shutdown(
        self,
        shutdown_type: TPM2_SU = TPM2_SU.STATE,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_Shutdown command.

        This function invokes the TPM2_Shutdown command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            shutdown_type (TPM2_SU): TPM2_SU_CLEAR or TPM2_SU_STATE.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_Shutdown

        TPM Command: TPM2_Shutdown
        """

        _check_friendly_int(shutdown_type, "shutdown_type", TPM2_SU)

        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            self._ctx.shutdown(shutdown_type)
            return

        _unsupported("shutdown")

    @_requires_open
    def self_test(
        self,
        full_test: bool,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_SelfTest command.

        This function invokes the TPM2_SelfTest command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            full_test (bool): True to run a full test. False to run tests that have yet to be executed.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_SelfTest

        TPM Command: TPM2_SelfTest
        """

        if not isinstance(full_test, bool):
            raise TypeError(
                f"Expected full_test to be type bool, got {type(full_test)}"
            )

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            self._ctx.self_test(full_test)
            return

        _unsupported("self_test")

    @_requires_open
    def incremental_self_test(
        self,
        to_test: TPML_ALG,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPML_ALG:
        """Invoke the TPM2_IncrementalSelfTest command.

        This function invokes the TPM2_IncrementalSelfTest command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            to_test (TPML_ALG): List of algorithms that should be tested.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPML_ALG list of of algorithms that need testing; the todo list.

        C Function: Esys_IncrementalSelfTest

        TPM Command: TPM2_IncrementalSelfTest
        """

        _check_session_types(session1, session2, session3)

        to_test_value = _get_value(to_test, TPML_ALG, "to_test")

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            return TPML_ALG(self._ctx.incremental_self_test(to_test_value))

        _unsupported("incremental_self_test")

    @_requires_open
    def get_test_result(
        self,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_MAX_BUFFER, TPM2_RC]:
        """Invoke the TPM2_GetTestResult command.

        This function invokes the TPM2_GetTestResult command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_MAX_BUFFER, TPM2_RC] the test result data and the return code from the test execution.

        C Function: Esys_GetTestResult

        TPM Command: TPM2_GetTestResult
        """
        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            out_data, test_result = self._ctx.get_test_result()
            return TPM2B_MAX_BUFFER(out_data), TPM2_RC(test_result)

        _unsupported("get_test_result")

    @_requires_open
    def start_auth_session(
        self,
        tpm_key: ESYS_TR,
        bind: ESYS_TR,
        session_type: TPM2_SE,
        symmetric: Union[TPMT_SYM_DEF, str, None],
        auth_hash: TPM2_ALG,
        nonce_caller: Union[TPM2B_NONCE, bytes, str, None] = None,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Invoke the TPM2_StartAuthSession command.

        This function invokes the TPM2_StartAuthSession command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            tpm_key (ESYS_TR): Handle of a loaded decrypt key used to encrypt salt.
            bind (ESYS_TR): Entity providing the authValue.
            session_type (TPM2_SE): Indicates the type of the session; simple HMAC or policy (including a trial policy).
            symmetric (TPMT_SYM_DEF, str, None): The algorithm and key size for parameter encryption. Can use strings understood
                by TPMT_SYM_DEF.parse() and None set the algorithm to TPM2_ALG.NULL.
            auth_hash (TPM2_ALG, str): Hash algorithm to use for the session. Can use strings as understood by TPM2_ALG.parse().
            nonce_caller (Union[TPM2B_NONCE, bytes, str, None]): Initial nonceCaller, sets nonceTPM size for the
                session. Can be None to have ESAPI generate it for the caller. Defaults to None.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR which is the handle of the started session.

        C Function: Esys_StartAuthSession

        TPM Command: TPM2_StartAuthSession
        """

        _check_handle_type(tpm_key, "tpm_key")
        _check_handle_type(bind, "bind")
        _check_session_types(session1, session2, session3)

        _check_friendly_int(session_type, "session_type", TPM2_SE)
        if isinstance(auth_hash, str):
            auth_hash = TPM2_ALG.parse(auth_hash)
        _check_friendly_int(auth_hash, "auth_hash", TPM2_ALG)

        nonce_caller_value = _get_value(
            nonce_caller, TPM2B_NONCE, "nonce_caller", allow_none=True
        )

        if isinstance(symmetric, str):
            symmetric = TPMT_SYM_DEF.parse(symmetric)
        elif symmetric is None:
            symmetric = TPMT_SYM_DEF(algorithm=TPM2_ALG.NULL)
        symmetric_value = _get_value(symmetric, TPMT_SYM_DEF, "symmetric")

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            python_nonce = None if nonce_caller_value is None else nonce_caller_value
            result = self._ctx.start_auth_session(
                tpm_key,
                bind,
                python_nonce,
                session_type,
                symmetric_value,
                auth_hash,
            )
            if result is not None:
                return ESYS_TR(result, ectx=self)

        _unsupported("start_auth_session")

    @_requires_open
    def trsess_set_attributes(
        self, session: ESYS_TR, attributes: Union[TPMA_SESSION, int], mask: int = 0xFF
    ) -> None:
        """Set session attributes.

        Set or unset a session's attributes according to the provided flags and mask.
        ``new_attributes = old_attributes & ~mask | flags & mask``
        Note: this function only applies to ESYS_TR objects that represent sessions.

        Args:
            session (ESYS_TR): The session handle.
            attributes (Union[TPMA_SESSION, int]): The attributes to be set or unset for the session.
            mask (int): The mask for the flags to be set or unset. Defaults to 0xFF.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TRSess_SetAttributes
        """
        _check_handle_type(session, "session")

        if not isinstance(attributes, (TPMA_SESSION, int)):
            raise TypeError(
                f"Expected attributes to be type int, got {type(attributes)}"
            )

        if not isinstance(mask, int):
            raise TypeError(f"Expected mask to be type int, got {type(attributes)}")

        if not self._ctx.set_session_attributes(session, attributes, mask):
            raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)

    @_requires_open
    def trsess_get_attributes(self, session: ESYS_TR) -> TPMA_SESSION:
        """Get session attributes.

        Get the session attributes.
        Note: this function only applies to ESYS_TR objects that represent sessions.

        Args:
            session (ESYS_TR): The session handle.

        Returns:
            The TPMA_SESSION attributes for the session

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TRSess_GetAttributes
        """
        _check_handle_type(session, "session")

        attributes = self._ctx.get_session_attributes(session)
        _require_result(attributes, "trsess_get_attributes")
        return TPMA_SESSION(attributes)

    @_requires_open
    def trsess_get_nonce_tpm(self, session: ESYS_TR) -> TPM2B_NONCE:
        """Retrieve the TPM nonce of an Esys_TR session object.

         Some operations (i.e. Esys_PolicySigned) require the nonce returned by the
         TPM during Esys_StartauthSession. This function provides this nonce to the
         caller.

        Args:
            session (ESYS_TR): The session handle.

        Returns:
            The TPMB_NONCE representing the current session nonce.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TRSess_GetNonceTPM
        """
        _check_handle_type(session, "session")

        return self._ctx.get_session_nonce(session)

    @_requires_open
    def tr_get_tpm_handle(self, esys_handle: ESYS_TR) -> TPM2_HANDLE:
        """Retrieves the associated TPM2_HANDLE from an ESYS_TR object.
         Retrieves the TPM2_HANDLE for an associated ESYS_TR object for use with the
         SAPI API or comparisons against raw TPM2_HANDLES from commands like
         TPM2_GetCapability or use of various handle bitwise comparisons. For example
         the mask TPM2_HR_NV_INDEX.

        Args:
            esys_handle (ESYS_TR): The ESYS_TR object to retrieve the TPM2_HANDLE from.

        Returns:
            The TPM2_HANDLE retrieved from the ESYS_TR object.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TR_GetTpmHandle
        """

        _check_handle_type(esys_handle, "esys_handle")

        python_handle = self._ctx.get_tpm_handle(esys_handle)
        if python_handle is not None:
            return TPM2_HANDLE(python_handle)
        raise TSS2_Exception(TSS2_RC.ESYS_RC_BAD_TR)

    @_requires_open
    def policy_restart(
        self,
        session_handle: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyRestart command.

        This function invokes the TPM2_PolicyRestart command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            session_handle (ESYS_TR): The handle for the policy session.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyRestart

        TPM Command: TPM2_PolicyRestart
        """

        _check_handle_type(session_handle, "session_handle")
        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyRestart,
            session_handle,
            (session1, session2, session3),
        ):
            return

        _unsupported("policy_restart")

    @_requires_open
    def create(
        self,
        parent_handle: ESYS_TR,
        in_sensitive: Optional[TPM2B_SENSITIVE_CREATE],
        in_public: Union[TPM2B_PUBLIC, str] = "rsa2048",
        outside_info: Union[TPM2B_DATA, bytes, str] = TPM2B_DATA(),
        creation_pcr: Union[TPML_PCR_SELECTION, str] = TPML_PCR_SELECTION(),
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[
        TPM2B_PRIVATE, TPM2B_PUBLIC, TPM2B_CREATION_DATA, TPM2B_DIGEST, TPMT_TK_CREATION
    ]:
        """Invoke the TPM2_Create command.

        This function invokes the TPM2_Create command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            parent_handle (ESYS_TR): Handle of parent for new object.
            in_sensitive (TPM2B_SENSITIVE_CREATE): The sensitive data, can be None for an empty TPM2B_SENSITIVE_CREATE.
            in_public (Union[TPM2B_PUBLIC, str]): The public template. Defaults to an rsa2048 template.
            outside_info (Union[TPM2B_DATA, bytes, str]): Data that will be included in the creation data for
                this object to provide permanent, verifiable linkage between
                this object and some object owner data. Defaults to empty TPM2B_DATA.
            creation_pcr (Union[TPML_PCR_SELECTION, str]): PCR that will be used in creation data. Defaults to an empty PCR selection.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An Tuple[TPM2B_PRIVATE, TPM2B_PUBLIC, TPM2B_CREATION_DATA, TPM2B_DIGEST, TPMT_TK_CREATION].

        C Function: Esys_Create

        TPM Command: TPM2_Create
        """

        _check_handle_type(parent_handle, "parent_handle")
        _check_session_types(session1, session2, session3)

        in_public_value = _get_value(in_public, TPM2B_PUBLIC, "in_public")

        if in_sensitive is None:
            in_sensitive = TPM2B_SENSITIVE_CREATE()
        in_sensitive_value = _get_value(
            in_sensitive, TPM2B_SENSITIVE_CREATE, "in_sensitive"
        )
        outside_info_value = _get_value(outside_info, TPM2B_DATA, "outside_info")
        creation_pCR_value = _get_value(
            creation_pcr, TPML_PCR_SELECTION, "creation_pcr"
        )

        password_auth = self._password_auth(
            "create", parent_handle, (session1, session2, session3)
        )
        result = self._ctx.create(
            parent_handle,
            in_sensitive_value,
            in_public_value,
            outside_info_value,
            creation_pCR_value,
            password_auth,
        )
        _require_result(result, "create")
        private, public, creation_data, creation_hash, ticket = result
        return (
            TPM2B_PRIVATE(private),
            TPM2B_PUBLIC(public),
            TPM2B_CREATION_DATA(creation_data),
            TPM2B_DIGEST(creation_hash),
            TPMT_TK_CREATION(ticket),
        )

    @_requires_open
    def load(
        self,
        parent_handle: ESYS_TR,
        in_private: TPM2B_PRIVATE,
        in_public: TPM2B_PUBLIC,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Invoke the TPM2_Load command.

        This function invokes the TPM2_Load command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            parent_handle (ESYS_TR): parentHandle TPM handle of parent key; shall not be a reserved
                handle.
            in_private (TPM2B_PRIVATE): The private portion of the object.
            in_public (TPM2B_PUBLIC): The public portion of the object.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR representing the handle of the loaded object.

        C Function: Esys_Load

        TPM Command: TPM2_Load
        """

        _check_handle_type(parent_handle, "parent_handle")
        _check_session_types(session1, session2, session3)

        in_public_value = _get_value(in_public, TPM2B_PUBLIC, "in_public")
        in_private_value = _get_value(in_private, TPM2B_PRIVATE, "in_private")

        password_auth = self._password_auth(
            "load", parent_handle, (session1, session2, session3)
        )
        resource = self._ctx.load(
            parent_handle,
            in_private_value,
            in_public_value,
            password_auth,
        )
        _require_result(resource, "load")
        return ESYS_TR(resource.esys_handle, ectx=self)

    @_requires_open
    def load_external(
        self,
        in_public: TPM2B_PUBLIC,
        in_private: TPM2B_SENSITIVE = None,
        hierarchy: ESYS_TR = ESYS_TR.NULL,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Invoke the TPM2_LoadExternal command.

        This function invokes the TPM2_LoadExternal command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            in_public (TPM2B_PUBLIC): The public portion of the object.
            in_private (TPM2B_SENSITIVE): The sensitive portion of the object. Defaults to None.
            hierarchy (ESYS_TR): Hierarchy with which the object area is associated.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR representing the handle of the loaded object.

        C Function: Esys_LoadExternal

        TPM Command: TPM2_LoadExternal
        """

        _check_friendly_int(hierarchy, "hierarchy", ESYS_TR)

        _check_session_types(session1, session2, session3)

        in_private_value = _get_value(
            in_private, TPM2B_SENSITIVE, "in_private", allow_none=True
        )

        in_public_value = _get_value(in_public, TPM2B_PUBLIC, "in_public")

        hierarchy = ESAPI._fixup_hierarchy(hierarchy)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            if in_private_value is None:
                in_private_value = TPM2B_SENSITIVE()
            resource = self._ctx.load_external(
                in_private_value, in_public_value, hierarchy
            )
            return ESYS_TR(resource.esys_handle, ectx=self)

        _unsupported("load_external")

    @_requires_open
    def read_public(
        self,
        object_handle: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_PUBLIC, TPM2B_NAME, TPM2B_NAME]:
        """Invoke the TPM2_ReadPublic command.

        This function invokes the TPM2_ReadPublic command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            object_handle (ESYS_TR): Handle of the object.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_PUBLIC, TPM2B_NAME, TPM2B_NAME] which is the public portion of the object, the name
            and the qualified name respectively.

        C Function: Esys_ReadPublic

        TPM Command: TPM2_ReadPublic
        """

        _check_handle_type(object_handle, "object_handle")
        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.read_public(object_handle)
            if result is not None:
                out_public, name, qualified_name = result
                return (
                    TPM2B_PUBLIC(out_public),
                    TPM2B_NAME(name),
                    TPM2B_NAME(qualified_name),
                )

        _unsupported("read_public")

    @_requires_open
    def activate_credential(
        self,
        activate_handle: ESYS_TR,
        key_handle: ESYS_TR,
        credential_blob: TPM2B_ID_OBJECT,
        secret: TPM2B_ENCRYPTED_SECRET,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_DIGEST:
        """Invoke the TPM2_ActivateCredential command.

        This function invokes the TPM2_ActivateCredential command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            activate_handle (ESYS_TR): Handle of the object associated with certificate
                in credentialBlob.
            key_handle (ESYS_TR): Loaded key used to decrypt the TPMS_SENSITIVE in
                credentialBlob.
            credential_blob (TPM2B_ID_OBJECT): The credential.
            secret (TPM2B_ENCRYPTED_SECRET): KeyHandle algorithm-dependent encrypted seed that
                protects credentialBlob.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            The cert_info, which is a TPM2B_DIGEST of the decrypted certificate information.

        C Function: Esys_ActivateCredential

        TPM Command: TPM2_ActivateCredential
        """
        _check_handle_type(activate_handle, "activate_handle")
        _check_handle_type(key_handle, "key_handle")

        _check_session_types(session1, session2, session3)

        credential_blob_value = _get_value(
            credential_blob, TPM2B_ID_OBJECT, "credential_blob"
        )
        secret_value = _get_value(secret, TPM2B_ENCRYPTED_SECRET, "secret")

        password_auths = self._password_auths(
            "activate_credential",
            (activate_handle, key_handle),
            (session1, session2, session3),
        )
        result = self._ctx.activate_credential(
            activate_handle,
            key_handle,
            credential_blob_value,
            secret_value,
            password_auths,
        )
        _require_result(result, "activate_credential")
        return TPM2B_DIGEST(result[0])

    @_requires_open
    def make_credential(
        self,
        handle: ESYS_TR,
        credential: TPM2B_DIGEST,
        object_name: TPM2B_NAME,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ID_OBJECT, TPM2B_ENCRYPTED_SECRET]:
        """Invoke the TPM2_MakeCredential command.

        This function invokes the TPM2_MakeCredential command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            handle (ESYS_TR): Loaded public area, used to encrypt the sensitive area
                containing the credential key.
            credential (TPM2B_DIGEST): The credential information.
            object_name (TPM2B_NAME): Name of the object to which the credential applies.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ID_OBJECT, TPM2B_ENCRYPTED_SECRET] which is the credential_blob and the secret portions
            respectively. The secret is a handle algorithm-dependent data that wraps the key that encrypts
            credential_blob.

        C Function: Esys_MakeCredential

        TPM Command: TPM2_MakeCredential
        """

        _check_handle_type(handle, "handle")

        _check_session_types(session1, session2, session3)

        credential_value = _get_value(credential, TPM2B_DIGEST, "credential")
        object_name_value = _get_value(object_name, TPM2B_NAME, "object_name")

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.make_credential(
                handle, credential_value, object_name_value
            )
            if result is not None:
                return (
                    TPM2B_ID_OBJECT(result[0]),
                    TPM2B_ENCRYPTED_SECRET(result[1]),
                )

        _unsupported("make_credential")

    @_requires_open
    def unseal(
        self,
        item_handle: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_SENSITIVE_DATA:
        """Invoke the TPM2_Unseal command.

        This function invokes the TPM2_Unseal command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            item_handle (ESYS_TR): The handle of a loaded data object.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_SENSITIVE_DATA which is the unsealed data.

        C Function: Esys_Unseal

        TPM Command: TPM2_Unseal
        """
        _check_handle_type(item_handle, "item_handle")

        _check_session_types(session1, session2, session3)

        password_auth = self._password_auth(
            "unseal", item_handle, (session1, session2, session3)
        )
        result = self._ctx.unseal(item_handle, password_auth)
        _require_result(result, "unseal")
        return TPM2B_SENSITIVE_DATA(result[0])

    @_requires_open
    def object_change_auth(
        self,
        object_handle: ESYS_TR,
        parent_handle: ESYS_TR,
        new_auth: Union[TPM2B_AUTH, str, bytes],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_PRIVATE:
        """Invoke the TPM2_ObjectChangeAuth command.

        This function invokes the TPM2_ObjectChangeAuth command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            object_handle (ESYS_TR): Handle of the object.
            parent_handle (ESYS_TR): Handle of the parent.
            new_auth (Union[TPM2B_AUTH, str, bytes]): New authorization value.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A new TPM2B_PRIVATE which includes the new_auth value.

        C Function: Esys_ObjectChangeAuth

        TPM Command: TPM2_ObjectChangeAuth
        """
        _check_handle_type(object_handle, "object_handle")
        _check_handle_type(parent_handle, "parent_handle")

        _check_session_types(session1, session2, session3)

        new_auth_value = _get_value(new_auth, TPM2B_AUTH, "new_auth")

        password = self._password_auth(
            "object_change_auth", object_handle, (session1, session2, session3)
        )
        result = self._ctx.object_change_auth(
            object_handle, parent_handle, new_auth_value, password
        )
        _require_result(result, "object_change_auth")
        return TPM2B_PRIVATE(result[0])

    @_requires_open
    def create_loaded(
        self,
        parent_handle: ESYS_TR,
        in_sensitive: Optional[TPM2B_SENSITIVE_CREATE],
        in_public: Union[TPM2B_TEMPLATE, str] = "rsa2048",
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[ESYS_TR, TPM2B_PRIVATE, TPM2B_PUBLIC]:
        """Invoke the TPM2_CreateLoaded command.

        This function invokes the TPM2_CreateLoaded command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            parent_handle (ESYS_TR): TPM2_Handle of a transient storage key, a persistent
                storage key, ESYS_TR.ENDORSEMENT, ESYS_TR.OWNER, ESYS_TR.PLATFORM+{PP},
                or ESYS_TR.NULL.
            in_sensitive (TPM2B_SENSITIVE_CREATE): The sensitive data, see TPM 2.0 Part 1 Sensitive
                Values. Accepts None for an empty TPM2B_SENSITIVE_CREATE.
            in_public (Union[TPM2B_TEMPLATE, str]): The public template (optional). Defaults to an rsa2048 key.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[ESYS_TR, TPM2B_PRIVATE, TPM2B_PUBLIC] which is the handle of the loaded object(object_handle),
            the sensitive area of the object (out_private), and the public portion of the created object (out_public).

        C Function: Esys_CreateLoaded

        TPM Command: TPM2_CreateLoaded
        """
        _check_handle_type(parent_handle, "parent_handle")

        _check_session_types(session1, session2, session3)

        if isinstance(in_public, str):
            in_public = TPM2B_TEMPLATE(TPMT_PUBLIC.parse(in_public).marshal())

        if in_sensitive is None:
            in_sensitive = TPM2B_SENSITIVE_CREATE()
        in_sensitive_value = _get_value(
            in_sensitive, TPM2B_SENSITIVE_CREATE, "in_sensitive"
        )
        in_public_value = _get_value(in_public, TPM2B_TEMPLATE, "in_public")

        password_auth = self._password_auth(
            "create_loaded", parent_handle, (session1, session2, session3)
        )
        result = self._ctx.create_loaded(
            parent_handle,
            in_sensitive_value,
            in_public_value,
            password_auth,
        )
        _require_result(result, "create_loaded")
        handle, private, public = result
        return (
            ESYS_TR(handle, ectx=self),
            TPM2B_PRIVATE(private),
            TPM2B_PUBLIC(public),
        )

    @_requires_open
    def duplicate(
        self,
        object_handle: ESYS_TR,
        new_parent_handle: ESYS_TR,
        encryption_key_in: TPM2B_DATA,
        symmetric_alg: TPMT_SYM_DEF_OBJECT,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_DATA, TPM2B_PRIVATE, TPM2B_ENCRYPTED_SECRET]:
        """Invoke the TPM2_Duplicate command.

        This function invokes the TPM2_Duplicate command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            object_handle (ESYS_TR): Loaded object to duplicate.
            new_parent_handle (ESYS_TR): The duplication parent, and hall reference the public area of an asymmetric
                 key.
            encryption_key_in (TPM2B_DATA): Symmetric encryption key. Can be None if no wrapping is to be performed.
            symmetric_alg (TPMT_SYM_DEF_OBJECT): Definition for the symmetric algorithm to be used
                for the inner wrapper
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_DATA, TPM2B_PRIVATE, TPM2B_ENCRYPTED_SECRET] which is the
            TPM2_If the caller provided an encryption key or if symmetric_alg was
            TPM2_ALG.NULL, then this will be the TPM2_Empty TPM2_Buffer; otherwise,
            it shall contain the TPM2_TPM-generated, symmetric encryption key for the
            inner wrapper, duplicate Private area that may be encrypted by encryption_key_in;
            and may be doubly encrypted and the Seed protected by the asymmetric algorithms
            of new parent (NP).

        C Function: Esys_Duplicate

        TPM Command: TPM2_Duplicate
        """
        _check_handle_type(object_handle, "object_handle")
        _check_handle_type(new_parent_handle, "new_parent_handle")
        _check_session_types(session1, session2, session3)

        encryption_key_in_value = _get_value(
            encryption_key_in, TPM2B_DATA, "encryption_key_in", allow_none=True
        )
        symmetric_alg_value = _get_value(
            symmetric_alg, TPMT_SYM_DEF_OBJECT, "symmetric_alg"
        )

        if (
            session1 not in (ESYS_TR.NONE, ESYS_TR.PASSWORD)
            and session2 == ESYS_TR.NONE
            and session3 == ESYS_TR.NONE
        ):
            if encryption_key_in_value is None:
                encryption_key_in_value = TPM2B_DATA()
            result = self._ctx.duplicate(
                object_handle,
                new_parent_handle,
                encryption_key_in_value,
                symmetric_alg_value,
                session1,
            )
            if result is not None:
                return (
                    TPM2B_DATA(result[0]),
                    TPM2B_PRIVATE(result[1]),
                    TPM2B_ENCRYPTED_SECRET(result[2]),
                )

        _unsupported("duplicate")

    @_requires_open
    def rewrap(
        self,
        old_parent: ESYS_TR,
        new_parent: ESYS_TR,
        in_duplicate: TPM2B_PRIVATE,
        name: Union[TPM2B_NAME, bytes, str],
        in_sym_seed: TPM2B_ENCRYPTED_SECRET,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_PRIVATE, TPM2B_ENCRYPTED_SECRET]:
        """Invoke the TPM2_Rewrap command.

        This function invokes the TPM2_Rewrap command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            old_parent (ESYS_TR): Parent of object.
            new_parent (ESYS_TR): New parent of the object.
            in_duplicate (TPM2B_PRIVATE): An object encrypted using symmetric key derived from
                inSymSeed.
            name (Union[TPM2B_NAME, bytes, str]): The Name of the object being rewrapped.
            in_sym_seed (TPM2B_ENCRYPTED_SECRET): The seed for the symmetric key and HMAC key.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_PRIVATE, TPM2B_ENCRYPTED_SECRET] which is the object encrypted using
            symmetric key derived from out_sym_seed and out_sym_seed which is the Seed for a
            symmetric key protected by newParent asymmetric key respecitevely.

        C Function: Esys_Rewrap

        TPM Command: TPM2_Rewrap
        """
        _check_handle_type(old_parent, "old_parent")
        _check_handle_type(new_parent, "new_parent")
        _check_session_types(session1, session2, session3)

        in_duplicate_value = _get_value(in_duplicate, TPM2B_PRIVATE, "in_duplicate")

        in_sym_seed_value = _get_value(
            in_sym_seed, TPM2B_ENCRYPTED_SECRET, "in_sym_seed"
        )

        name_value = _get_value(name, TPM2B_NAME, "name")

        password = self._password_auth(
            "rewrap", old_parent, (session1, session2, session3)
        )
        result = self._ctx.rewrap(
            old_parent,
            new_parent,
            in_duplicate_value,
            name_value,
            in_sym_seed_value,
            password,
        )
        _require_result(result, "rewrap")
        return (
            TPM2B_PRIVATE(result[0]),
            TPM2B_ENCRYPTED_SECRET(result[1]),
        )

    @_requires_open
    def import_(
        self,
        parent_handle: ESYS_TR,
        encryption_key: Union[TPM2B_DATA, bytes, str],
        object_public: TPM2B_PUBLIC,
        duplicate: TPM2B_PRIVATE,
        in_sym_seed: TPM2B_ENCRYPTED_SECRET,
        symmetric_alg: TPMT_SYM_DEF_OBJECT,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_PRIVATE:
        """Invoke the TPM2_Import command.

        This function invokes the TPM2_Import command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            parent_handle (ESYS_TR): The handle of the new parent for the object.
            encryption_key (Union[TPM2B_DATA, bytes, str]): The optional symmetric
                encryption key used as the inner wrapper for duplicate.
            object_public (TPM2B_PUBLIC): The public area of the object to be imported.
            duplicate (TPM2B_PRIVATE): The symmetrically encrypted duplicate object that may
                contain an inner symmetric wrapper.
            in_sym_seed (TPM2B_ENCRYPTED_SECRET): The seed for the symmetric key and HMAC key.
            symmetric_alg (TPMT_SYM_DEF_OBJECT): Definition for the symmetric algorithm to use for
                the inner wrapper.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_PRIVATE which is the sensitive area encrypted with the symmetric key
            of parentHandle.

        C Function: Esys_Import

        TPM Command: TPM2_Import
        """
        _check_handle_type(parent_handle, "parent_handle")
        _check_session_types(session1, session2, session3)

        encryption_key_value = _get_value(encryption_key, TPM2B_DATA, "encryption_key")

        object_public_value = _get_value(object_public, TPM2B_PUBLIC, "object_public")

        duplicate_value = _get_value(duplicate, TPM2B_PRIVATE, "duplicate")

        in_sym_seed_value = _get_value(
            in_sym_seed, TPM2B_ENCRYPTED_SECRET, "in_sym_seed"
        )

        symmetric_alg_value = _get_value(
            symmetric_alg, TPMT_SYM_DEF_OBJECT, "symmetric_alg"
        )

        password = self._password_auth(
            "import_", parent_handle, (session1, session2, session3)
        )
        result = self._ctx.import_object(
            parent_handle,
            encryption_key_value,
            object_public_value,
            duplicate_value,
            in_sym_seed_value,
            symmetric_alg_value,
            password,
        )
        _require_result(result, "import_")
        return TPM2B_PRIVATE(result[0])

    @_requires_open
    def rsa_encrypt(
        self,
        key_handle: ESYS_TR,
        message: Union[TPM2B_PUBLIC_KEY_RSA, bytes, str],
        in_scheme: TPMT_RSA_DECRYPT,
        label: Union[TPM2B_DATA, bytes, str, None] = None,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_PUBLIC_KEY_RSA:
        """Invoke the TPM2_RSA_Encrypt command.

        This function invokes the TPM2_RSA_Encrypt command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR): Reference to public portion of RSA key to use for
                encryption.
            message (Union[TPM2B_PUBLIC_KEY_RSA, bytes, str]): Message to be encrypted.
            in_scheme (TPMT_RSA_DECRYPT): TPM2_The padding scheme to use if scheme associated with
                keyHandle is TPM2_ALG_NULL.
            label (Union[TPM2B_DATA, bytes, str, None]): label to be associated with the message (optional).
                Defaults to None.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_PUBLIC_KEY_RSA which is the encrypted output.

        C Function: Esys_RSA_Encrypt

        TPM Command: TPM2_RSA_Encrypt
        """

        _check_handle_type(key_handle, "key_handle")
        _check_session_types(session1, session2, session3)

        in_scheme_value = _get_value(in_scheme, TPMT_RSA_DECRYPT, "in_scheme")
        message_value = _get_value(message, TPM2B_PUBLIC_KEY_RSA, "message")
        label_value = _get_value(label, TPM2B_DATA, "label", allow_none=True)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            if label_value is None:
                label_value = TPM2B_DATA()
            result = self._ctx.rsa_encrypt(
                key_handle, message_value, in_scheme_value, label_value
            )
            if result is not None:
                return TPM2B_PUBLIC_KEY_RSA(result[0])

        _unsupported("rsa_encrypt")

    @_requires_open
    def rsa_decrypt(
        self,
        key_handle: ESYS_TR,
        cipher_text: Union[TPM2B_PUBLIC_KEY_RSA, bytes, str],
        in_scheme: TPMT_RSA_DECRYPT,
        label: Union[TPM2B_DATA, bytes, str, None] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_PUBLIC_KEY_RSA:
        """Invoke the TPM2_RSA_Decrypt command.

        This function invokes the TPM2_RSA_Decrypt command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR): RSA key to use for decryption.
            cipher_text (Union[TPM2B_PUBLIC_KEY_RSA, bytes, str]): Cipher text to be decrypted.
            in_scheme (TPMT_RSA_DECRYPT): TPM2_The padding scheme to use if scheme associated with
                keyHandle is TPM2_ALG_NULL.
            label (Union[TPM2B_DATA, bytes, str, None]): whose association with the message is to be verified.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_PUBLIC_KEY_RSA which is the Decrypted output.

        C Function: Esys_RSA_Decrypt

        TPM Command: TPM2_RSA_Decrypt
        """

        _check_handle_type(key_handle, "key_handle")
        _check_session_types(session1, session2, session3)

        in_scheme_value = _get_value(in_scheme, TPMT_RSA_DECRYPT, "in_scheme")
        cipher_text_value = _get_value(cipher_text, TPM2B_PUBLIC_KEY_RSA, "cipher_text")
        label_value = _get_value(label, TPM2B_DATA, "label", allow_none=True)

        password_auth = self._password_auth(
            "rsa_decrypt", key_handle, (session1, session2, session3)
        )
        if label_value is None:
            label_value = TPM2B_DATA()
        result = self._ctx.rsa_decrypt(
            key_handle,
            cipher_text_value,
            in_scheme_value,
            label_value,
            password_auth,
        )
        _require_result(result, "rsa_decrypt")
        return TPM2B_PUBLIC_KEY_RSA(result[0])

    @_requires_open
    def ecdh_key_gen(
        self,
        key_handle: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ECC_POINT, TPM2B_ECC_POINT]:
        """Invoke the TPM2_ECDH_KeyGen command.

        This function invokes the TPM2_ECDH_KeyGen command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR): Handle of a loaded ECC key public area.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            :A Tuple[TPM2B_ECC_POINT, TPM2B_ECC_POINT] which is the zPoint Results of P := h[de]Qs
            and pubPoint Generated ephemeral public point (Qe) respectively.

        C Function: Esys_ECDH_KeyGen

        TPM Command: TPM2_ECDH_KeyGen
        """

        _check_handle_type(key_handle, "key_handle")
        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.ecdh_key_gen(key_handle)
            if result is not None:
                return (
                    TPM2B_ECC_POINT(result[0]),
                    TPM2B_ECC_POINT(result[1]),
                )

        _unsupported("ecdh_key_gen")

    @_requires_open
    def ecdh_zgen(
        self,
        key_handle: ESYS_TR,
        in_point: TPM2B_ECC_POINT,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_ECC_POINT:
        """Invoke the TPM2_ECDH_ZGen command.

        This function invokes the TPM2_ECDH_ZGen command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR): Handle of a loaded ECC key.
            in_point (TPM2B_ECC_POINT): A public key.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_ECC_POINT which is the X and Y coordinates of the product of the
                multiplication Z = (xZ , yZ) := [hdS]QB.

        C Function: Esys_ECDH_ZGen

        TPM Command: TPM2_ECDH_ZGen
        """

        _check_handle_type(key_handle, "key_handle")
        _check_session_types(session1, session2, session3)

        in_point_value = _get_value(in_point, TPM2B_ECC_POINT, "in_point")

        password_auth = self._password_auth(
            "ecdh_zgen", key_handle, (session1, session2, session3)
        )
        result = self._ctx.ecdh_zgen(key_handle, in_point_value, password_auth)
        _require_result(result, "ecdh_zgen")
        return TPM2B_ECC_POINT(result[0])

    @_requires_open
    def ecc_parameters(
        self,
        curve_id: TPM2_ECC_CURVE,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPMS_ALGORITHM_DETAIL_ECC:
        """Invoke the TPM2_ECC_Parameters command.

        This function invokes the TPM2_ECC_Parameters command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            curve_id (TPM2_ECC_CURVE): Parameter set selector.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPMS_ALGORITHM_DETAIL_ECC ECC parameters for the selected curve.

        C Function: Esys_ECC_Parameters

        TPM Command: TPM2_ECC_Parameters
        """

        _check_friendly_int(curve_id, "curve_id", TPM2_ECC_CURVE)

        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            parameters = self._ctx.ecc_parameters(curve_id)
            return TPMS_ALGORITHM_DETAIL_ECC(parameters)

        _unsupported("ecc_parameters")

    @_requires_open
    def zgen_2_phase(
        self,
        key_a: ESYS_TR,
        in_qs_b: TPM2B_ECC_POINT,
        in_qe_b: TPM2B_ECC_POINT,
        in_scheme: TPM2_ALG,
        counter: int,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ECC_POINT, TPM2B_ECC_POINT]:
        """Invoke the TPM2_ZGen_2Phase command.

        This function invokes the TPM2_ZGen_2Phase command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_a (ESYS_TR): Handle of an unrestricted decryption key ECC.
            in_qs_b (TPM2B_ECC_POINT): party's static public key (Qs,B = (Xs,B, Ys,B)).
            in_qe_b (TPM2B_ECC_POINT): party's ephemeral public key (Qe,B = (Xe,B, Ye,B)).
            in_scheme (TPM2_ALG): The key exchange scheme.
            counter (int): Value returned by TPM2_EC_Ephemeral().
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ECC_POINT, TPM2B_ECC_POINT] which are the X and Y coordinates of the first and second
            computed values (scheme dependent) respectively.

        C Function: Esys_ZGen_2Phase

        TPM Command: TPM2_ZGen_2Phase
        """

        _check_handle_type(key_a, "key_a")

        _check_session_types(session1, session2, session3)

        _check_friendly_int(in_scheme, "in_scheme", TPM2_ALG)

        if not isinstance(counter, int):
            raise TypeError(f"Expected counter to be type int, got {type(counter)}")

        if counter < 0 or counter > 65535:
            raise ValueError(
                f"Expected counter to be in range of uint16_t, got {counter}"
            )

        in_qs_b_value = _get_value(in_qs_b, TPM2B_ECC_POINT, "in_qs_b")
        in_qe_b_value = _get_value(in_qe_b, TPM2B_ECC_POINT, "in_qe_b")

        password = self._password_auth(
            "zgen_2_phase", key_a, (session1, session2, session3)
        )
        result = self._ctx.zgen_2phase(
            key_a,
            in_qs_b_value,
            in_qe_b_value,
            in_scheme,
            counter,
            password,
        )
        _require_result(result, "zgen_2_phase")
        return (
            TPM2B_ECC_POINT(result[0]),
            TPM2B_ECC_POINT(result[1]),
        )

    @_requires_open
    def encrypt_decrypt(
        self,
        key_handle: ESYS_TR,
        decrypt: bool,
        mode: TPM2_ALG,
        iv_in: Union[TPM2B_IV, bytes, str],
        in_data: Union[TPM2B_MAX_BUFFER, bytes, str],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_MAX_BUFFER, TPM2B_IV]:
        """Invoke the TPM2_EncryptDecrypt command.

        This function invokes the TPM2_EncryptDecrypt command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR): The symmetric key used for the operation.
            decrypt (bool): If True, then the operation is decryption; if False, the
                operation is encryption.
            mode (TPM2_ALG): Symmetric mode.
            iv_in (Union[TPM2B_IV, bytes, str]): An initial value as required by the algorithm.
            in_data (Union[TPM2B_MAX_BUFFER, bytes, str]): The data to be encrypted/decrypted.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_MAX_BUFFER, TPM2B_IV] which is the encrypted or decrypted output and the
            chaining value to use for IV in next round respectively.

        C Function: Esys_EncryptDecrypt

        TPM Command: TPM2_EncryptDecrypt
        """

        _check_handle_type(key_handle, "key_handle")

        _check_session_types(session1, session2, session3)

        _check_friendly_int(mode, "mode", TPM2_ALG)

        iv_in_value = _get_value(iv_in, TPM2B_IV, "iv_in")
        in_data_value = _get_value(in_data, TPM2B_MAX_BUFFER, "in_data")

        if not isinstance(decrypt, bool):
            raise TypeError(f"Expected decrypt to be type bool, got {type(decrypt)}")

        password_auth = self._password_auth(
            "encrypt_decrypt", key_handle, (session1, session2, session3)
        )
        result = self._ctx.encrypt_decrypt(
            key_handle,
            decrypt,
            mode,
            iv_in_value,
            in_data_value,
            password_auth,
            version=1,
        )
        _require_result(result, "encrypt_decrypt")
        return (
            TPM2B_MAX_BUFFER(result[0]),
            TPM2B_IV(result[1]),
        )

    @_requires_open
    def encrypt_decrypt_2(
        self,
        key_handle: ESYS_TR,
        decrypt: bool,
        mode: TPM2_ALG,
        iv_in: Union[TPM2B_IV, bytes, str],
        in_data: Union[TPM2B_MAX_BUFFER, bytes, str],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_MAX_BUFFER, TPM2B_IV]:
        """Invoke the TPM2_EncryptDecrypt2 command.

        This function invokes the TPM2_EncryptDecrypt2 command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR): The symmetric key used for the operation.
            decrypt (bool): If True, then the operation is decryption; if False, the
                operation is encryption.
            mode (TPM2_ALG): Symmetric mode.
            iv_in (Union[TPM2B_IV, bytes, str]): An initial value as required by the algorithm.
            in_data (Union[TPM2B_MAX_BUFFER, bytes, str]): The data to be encrypted/decrypted.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_MAX_BUFFER, TPM2B_IV] which is the encrypted or decrypted output and the
            chaining value to use for IV in next round respectively.

        C Function: Esys_EncryptDecrypt2

        TPM Command: TPM2_EncryptDecrypt2
        """

        _check_handle_type(key_handle, "key_handle")

        _check_session_types(session1, session2, session3)

        _check_friendly_int(mode, "mode", TPM2_ALG)

        iv_in_value = _get_value(iv_in, TPM2B_IV, "iv_in")
        in_data_value = _get_value(in_data, TPM2B_MAX_BUFFER, "in_data")

        if not isinstance(decrypt, bool):
            raise TypeError("Expected decrypt to be type bool, got {type(decrypt)}")

        password_auth = self._password_auth(
            "encrypt_decrypt_2", key_handle, (session1, session2, session3)
        )
        result = self._ctx.encrypt_decrypt(
            key_handle,
            decrypt,
            mode,
            iv_in_value,
            in_data_value,
            password_auth,
            version=2,
        )
        _require_result(result, "encrypt_decrypt_2")
        return (
            TPM2B_MAX_BUFFER(result[0]),
            TPM2B_IV(result[1]),
        )

    @_requires_open
    def hash(
        self,
        data: Union[TPM2B_MAX_BUFFER, bytes, str],
        hash_alg: TPM2_ALG,
        hierarchy: ESYS_TR = ESYS_TR.OWNER,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_DIGEST, TPMT_TK_HASHCHECK]:
        """Invoke the TPM2_Hash command.

        This function invokes the TPM2_Hash command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            data (Union[TPM2B_MAX_BUFFER, bytes, str]): Data to be hashed.
            hash_alg (TPM2_ALG): TPM2_Algorithm for the hash being computed - shall not be TPM2_ALG_NULL.
            hierarchy (ESYS_TR): Hierarchy to use for the ticket (ESYS_TR.NULL allowed). Defaults to ESYS_TR.OWNER.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_DIGEST, TPMT_TK_HASHCHECK] which is the hash and validation TPM2_Ticket indicating that the sequence of octets used to
            compute outDigest did not start with TPM2_GENERATED_VALUE respectively.

        C Function: Esys_Hash

        TPM Command: TPM2_Hash
        """

        _check_session_types(session1, session2, session3)

        _check_friendly_int(hash_alg, "hash_alg", TPM2_ALG)

        _check_friendly_int(hierarchy, "hierarchy", ESYS_TR)
        hierarchy = ESAPI._fixup_hierarchy(hierarchy)

        data_value = _get_value(data, TPM2B_MAX_BUFFER, "data")

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            out_hash, validation = self._ctx.hash(data_value, hash_alg, hierarchy)
            return (
                TPM2B_DIGEST(out_hash),
                TPMT_TK_HASHCHECK(validation),
            )

        _unsupported("hash")

    @_requires_open
    def hmac(
        self,
        handle: ESYS_TR,
        buffer: Union[TPM2B_MAX_BUFFER, bytes, str],
        hash_alg: TPM2_ALG,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_DIGEST:
        """Invoke the TPM2_HMAC command.

        This function invokes the TPM2_HMAC command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            handle (ESYS_TR): Handle for the symmetric signing key providing the HMAC key.
            buffer (Union[TPM2B_MAX_BUFFER, bytes, str]): HMAC data.
            hash_alg (TPM2_ALG): Algorithm to use for HMAC.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_DIGEST result of the HMAC.

        C Function: Esys_HMAC

        TPM Command: TPM2_HMAC
        """
        _check_handle_type(handle, "handle")
        _check_session_types(session1, session2, session3)

        _check_friendly_int(hash_alg, "hash_alg", TPM2_ALG)

        buffer_value = _get_value(buffer, TPM2B_MAX_BUFFER, "buffer")

        password_auth = self._password_auth(
            "hmac", handle, (session1, session2, session3)
        )
        result = self._ctx.hmac(handle, buffer_value, hash_alg, password_auth)
        _require_result(result, "hmac")
        return TPM2B_DIGEST(result[0])

    @_requires_open
    def mac(
        self,
        handle: ESYS_TR,
        buffer: Union[TPM2B_MAX_BUFFER, bytes, str],
        hash_alg: TPM2_ALG,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_DIGEST:
        """Invoke the TPM2_MAC command.

        This function invokes the TPM2_MAC command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            handle (ESYS_TR): Handle for the symmetric signing key providing the HMAC key.
            buffer (Union[TPM2B_MAX_BUFFER, bytes, str]): MAC data.
            hash_alg (TPM2_ALG): Algorithm to use for MAC.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_DIGEST result of the MAC.

        C Function: Esys_MAC

        TPM Command: TPM2_MAC
        """
        _check_handle_type(handle, "handle")
        _check_session_types(session1, session2, session3)

        _check_friendly_int(hash_alg, "hash_alg", TPM2_ALG)

        buffer_value = _get_value(buffer, TPM2B_MAX_BUFFER, "buffer")

        password_auth = self._password_auth(
            "mac", handle, (session1, session2, session3)
        )
        result = self._ctx.hmac(
            handle,
            buffer_value,
            hash_alg,
            password_auth,
            command_code=TPM2_CC.MAC,
        )
        _require_result(result, "mac")
        return TPM2B_DIGEST(result[0])

    @_requires_open
    def get_random(
        self,
        bytes_requested: int,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_DIGEST:
        """Invoke the TPM2_GetRandom command.

        This function invokes the TPM2_GetRandom command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            bytes_requested (int): Number of octets to return.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_DIGEST of the random octets.

        C Function: Esys_GetRandom

        TPM Command: TPM2_GetRandom
        """

        _check_session_types(session1, session2, session3)

        if not isinstance(bytes_requested, int):
            raise TypeError(
                f"Expected bytes_requested type to be int, got {type(bytes_requested)}"
            )

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            return TPM2B_DIGEST(self._ctx.get_random(bytes_requested))
        if (
            session1 not in (ESYS_TR.NONE, ESYS_TR.PASSWORD)
            and session2 == ESYS_TR.NONE
            and session3 == ESYS_TR.NONE
        ):
            return TPM2B_DIGEST(self._ctx.get_random_session(bytes_requested, session1))

        _unsupported("get_random")

    @_requires_open
    def stir_random(
        self,
        in_data: Union[TPM2B_SENSITIVE_DATA, bytes, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_StirRandom command.

        This function invokes the TPM2_StirRandom command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            in_data (Union[TPM2B_SENSITIVE_DATA, bytes, str]): Additional information.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_StirRandom

        TPM Command: TPM2_StirRandom
        """

        _check_session_types(session1, session2, session3)

        in_data_value = _get_value(in_data, TPM2B_SENSITIVE_DATA, "in_data")

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            self._ctx.stir_random(in_data_value)
            return

        _unsupported("stir_random")

    @_requires_open
    def hmac_start(
        self,
        handle: ESYS_TR,
        auth: Union[TPM2B_AUTH, bytes, str],
        hash_alg: TPM2_ALG,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Invoke the TPM2_HMAC_Start command.

        This function invokes the TPM2_HMAC_Start command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            handle (ESYS_TR): Handle of an HMAC key.
            auth (Union[TPM2B_AUTH, bytes, str]): Authorization value for subsequent use of the sequence.
            hash_alg (TPM2_ALG): The hash algorithm to use for the HMAC.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR handle of ESYS resource for TPMI_DH_OBJECT.

        C Function: Esys_HMAC_Start

        TPM Command: TPM2_HMAC_Start
        """

        _check_handle_type(handle, "handle")

        _check_session_types(session1, session2, session3)

        _check_friendly_int(hash_alg, "hash_alg", TPM2_ALG)

        if auth is None:
            auth = TPM2B_AUTH()

        auth_value = _get_value(auth, TPM2B_AUTH, "auth")

        password_auth = self._password_auth(
            "hmac_start", handle, (session1, session2, session3)
        )
        result = self._ctx.hmac_start(handle, auth_value, hash_alg, password_auth)
        _require_result(result, "hmac_start")
        return ESYS_TR(result, ectx=self)

    @_requires_open
    def mac_start(
        self,
        handle: ESYS_TR,
        auth: Union[TPM2B_AUTH, bytes, str],
        hash_alg: TPM2_ALG,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Invoke the TPM2_MAC_Start command.

        This function invokes the TPM2_MAC_Start command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            handle (ESYS_TR): Handle of an MAC key.
            auth (Union[TPM2B_AUTH, bytes, str]): Authorization value for subsequent use of the sequence.
            hash_alg (TPM2_ALG): The hash algorithm to use for the MAC.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR handle of ESYS resource for TPMI_DH_OBJECT.

        C Function: Esys_MAC_Start

        TPM Command: TPM2_MAC_Start
        """

        _check_handle_type(handle, "handle")

        _check_session_types(session1, session2, session3)

        _check_friendly_int(hash_alg, "hash_alg", TPM2_ALG)

        if auth is None:
            auth = TPM2B_AUTH()

        auth_value = _get_value(auth, TPM2B_AUTH, "auth")

        password_auth = self._password_auth(
            "mac_start", handle, (session1, session2, session3)
        )
        result = self._ctx.hmac_start(
            handle,
            auth_value,
            hash_alg,
            password_auth,
            command_code=TPM2_CC.MAC_Start,
        )
        _require_result(result, "mac_start")
        return ESYS_TR(result, ectx=self)

    @_requires_open
    def hash_sequence_start(
        self,
        auth: Union[TPM2B_AUTH, bytes, str],
        hash_alg: TPM2_ALG,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Invoke the TPM2_HashSequenceStart command.

        This function invokes the TPM2_HashSequenceStart command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth (Union[TPM2B_AUTH, bytes, str]): Authorization value for subsequent use of the sequence.
            hash_alg (TPM2_ALG): The hash algorithm to use for the hash sequence.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR handle of ESYS resource for TPMI_DH_OBJECT.

        C Function: Esys_HashSequenceStart

        TPM Command: TPM2_HashSequenceStart
        """

        _check_session_types(session1, session2, session3)

        _check_friendly_int(hash_alg, "hash_alg", TPM2_ALG)

        if auth is None:
            auth = TPM2B_AUTH()

        auth_value = _get_value(auth, TPM2B_AUTH, "auth")

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.hash_sequence_start(auth_value, hash_alg)
            return ESYS_TR(result, ectx=self)

        _unsupported("hash_sequence_start")

    @_requires_open
    def sequence_update(
        self,
        sequence_handle: ESYS_TR,
        buffer: Union[TPM2B_MAX_BUFFER, bytes, str],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_SequenceUpdate command.

        This function invokes the TPM2_SequenceUpdate command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sequence_handle (ESYS_TR): Handle for the sequence object.
            buffer (Union[TPM2B_MAX_BUFFER, bytes, str]): Data to be added to hash.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_SequenceUpdate

        TPM Command: TPM2_SequenceUpdate
        """

        _check_handle_type(sequence_handle, "sequence_handle")
        _check_session_types(session1, session2, session3)

        buffer_value = _get_value(buffer, TPM2B_MAX_BUFFER, "buffer", allow_none=True)

        password_auth = self._password_auth(
            "sequence_update", sequence_handle, (session1, session2, session3)
        )
        if buffer_value is None:
            buffer_value = TPM2B_MAX_BUFFER()
        if self._ctx.sequence_update(sequence_handle, buffer_value, password_auth):
            return

        _unsupported("sequence_update")

    @_requires_open
    def sequence_complete(
        self,
        sequence_handle: ESYS_TR,
        buffer: Union[TPM2B_MAX_BUFFER, bytes, str],
        hierarchy: ESYS_TR = ESYS_TR.OWNER,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_DIGEST, TPMT_TK_HASHCHECK]:
        """Invoke the TPM2_SequenceComplete command.

        This function invokes the TPM2_SequenceComplete command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sequence_handle (ESYS_TR): Authorization for the sequence.
            buffer (Union[TPM2B_MAX_BUFFER, bytes, str]): Data to be added to the hash/HMAC.
            hierarchy (ESYS_TR): Hierarchy of the ticket for a hash.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_DIGEST, TPMT_TK_HASHCHECK] which is the The returned HMAC or digest in a sized buffer
            and the TPM2_Ticket indicating that the sequence of octets used to compute outDigest did not start
            with TPM2_GENERATED_VALUE respectively.

        C Function: Esys_SequenceComplete

        TPM Command: TPM2_SequenceComplete
        """

        _check_handle_type(sequence_handle, "sequence_handle")
        _check_session_types(session1, session2, session3)

        _check_friendly_int(hierarchy, "hierarchy", ESYS_TR)
        hierarchy = ESAPI._fixup_hierarchy(hierarchy)

        buffer_value = _get_value(buffer, TPM2B_MAX_BUFFER, "buffer", allow_none=True)

        password_auth = self._password_auth(
            "sequence_complete", sequence_handle, (session1, session2, session3)
        )
        if buffer_value is None:
            buffer_value = TPM2B_MAX_BUFFER()
        result = self._ctx.sequence_complete(
            sequence_handle, buffer_value, hierarchy, password_auth
        )
        _require_result(result, "sequence_complete")
        return (
            TPM2B_DIGEST(result[0]),
            TPMT_TK_HASHCHECK(result[1]),
        )

    @_requires_open
    def event_sequence_complete(
        self,
        pcr_handle: ESYS_TR,
        sequence_handle: ESYS_TR,
        buffer: Union[TPM2B_MAX_BUFFER, bytes, str],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPML_DIGEST_VALUES:
        """Invoke the TPM2_EventSequenceComplete command.

        This function invokes the TPM2_EventSequenceComplete command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            pcr_handle (ESYS_TR): PCR to be extended with the Event data.
            sequence_handle (ESYS_TR): Authorization for the sequence.
            buffer (Union[TPM2B_MAX_BUFFER, bytes, str]): Data to be added to the Event.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPML_DIGEST_VALUES a list of digests computed for the PCR.

        C Function: Esys_EventSequenceComplete

        TPM Command: TPM2_EventSequenceComplete
        """

        _check_handle_type(sequence_handle, "sequence_handle")
        _check_session_types(session1, session2, session3)

        _check_friendly_int(pcr_handle, "pcr_handle", ESYS_TR)

        buffer_value = _get_value(buffer, TPM2B_MAX_BUFFER, "buffer", allow_none=True)

        password_auths = self._password_auths(
            "event_sequence_complete",
            (pcr_handle, sequence_handle),
            (session1, session2, session3),
        )
        if buffer_value is None:
            buffer_value = TPM2B_MAX_BUFFER()
        result = self._ctx.event_sequence_complete(
            pcr_handle,
            sequence_handle,
            buffer_value,
            *password_auths,
        )
        _require_result(result, "event_sequence_complete")
        return TPML_DIGEST_VALUES(result[0])

    @_requires_open
    def certify(
        self,
        object_handle: ESYS_TR,
        sign_handle: ESYS_TR,
        qualifying_data: Union[TPM2B_DATA, bytes, str],
        in_scheme: TPMT_SIG_SCHEME,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ATTEST, TPMT_SIGNATURE]:
        """Invoke the TPM2_Certify command.

        This function invokes the TPM2_Certify command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            object_handle (ESYS_TR): Handle of the object to be certified.
            sign_handle (ESYS_TR): Handle of the key used to sign the attestation    structure.
            qualifying_data (Union[TPM2B_DATA, bytes, str]): User provided qualifying data.
            in_scheme (TPMT_SIG_SCHEME): TPM2_Signing scheme to use if the scheme for signHandle is
                TPM2_ALG_NULL.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ATTEST, TPMT_SIGNATURE] which is the structure that was signed, known as certify_info and
            the signature computed over certify_info.

        C Function: Esys_Certify

        TPM Command: TPM2_Certify
        """

        _check_handle_type(object_handle, "object_handle")
        _check_handle_type(sign_handle, "sign_handle")
        _check_session_types(session1, session2, session3)

        qualifying_data_value = _get_value(
            qualifying_data, TPM2B_DATA, "qualifying_data"
        )
        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")

        password_auths = self._password_auths(
            "certify", (object_handle, sign_handle), (session1, session2, session3)
        )
        result = self._ctx.certify(
            object_handle,
            sign_handle,
            qualifying_data_value,
            in_scheme_value,
            password_auths,
        )
        _require_result(result, "certify")
        return (
            TPM2B_ATTEST(result[0]),
            TPMT_SIGNATURE(result[1]),
        )

    @_requires_open
    def certify_creation(
        self,
        sign_handle: ESYS_TR,
        object_handle: ESYS_TR,
        qualifying_data: Union[TPM2B_DATA, bytes, str],
        creation_hash: Union[TPM2B_DIGEST, bytes, str],
        in_scheme: TPMT_SIG_SCHEME,
        creation_ticket: TPMT_TK_CREATION,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ATTEST, TPMT_SIGNATURE]:
        """Invoke the TPM2_CertifyCreation command.

        This function invokes the TPM2_CertifyCreation command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sign_handle (ESYS_TR): Handle of the key that will sign the attestation block.
            object_handle (ESYS_TR): The object associated with the creation data.
            qualifying_data (Union[TPM2B_DATA, bytes, str]): User provided qualifying data.
            creation_hash (Union[TPM2B_DIGEST, bytes, str]): Hash of the creation data produced by TPM2_Create()
                or TPM2_CreatePrimary().
            in_scheme (TPMT_SIG_SCHEME): TPM2_Signing scheme to use if the scheme for signHandle is
                TPM2_ALG_NULL.
            creation_ticket (TPMT_TK_CREATION): Ticket produced by TPM2_Create() or TPM2_CreatePrimary().
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ATTEST, TPMT_SIGNATURE] which is the structure that was signed, known as certify_info and
            the signature computed over certify_info.

        C Function: Esys_CertifyCreation

        TPM Command: TPM2_CertifyCreation
        """

        _check_handle_type(object_handle, "object_handle")
        _check_handle_type(sign_handle, "sign_handle")
        _check_session_types(session1, session2, session3)

        qualifying_data_value = _get_value(
            qualifying_data, TPM2B_DATA, "qualifying_data"
        )
        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")
        creation_hash_value = _get_value(creation_hash, TPM2B_DIGEST, "creation_hash")
        creation_ticket_value = _get_value(
            creation_ticket, TPMT_TK_CREATION, "creation_ticket"
        )

        password_auth = self._password_auth(
            "certify_creation", sign_handle, (session1, session2, session3)
        )
        result = self._ctx.certify_creation(
            sign_handle,
            object_handle,
            qualifying_data_value,
            creation_hash_value,
            in_scheme_value,
            creation_ticket_value,
            password_auth,
        )
        _require_result(result, "certify_creation")
        return (
            TPM2B_ATTEST(result[0]),
            TPMT_SIGNATURE(result[1]),
        )

    @_requires_open
    def quote(
        self,
        sign_handle: ESYS_TR,
        pcr_select: Union[TPML_PCR_SELECTION, str],
        qualifying_data: Union[TPM2B_DATA, bytes, str],
        in_scheme: TPMT_SIG_SCHEME = TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL),
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ATTEST, TPMT_SIGNATURE]:
        """Invoke the TPM2_Quote command.

        This function invokes the TPM2_Quote command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sign_handle (ESYS_TR): Handle of key that will perform signature.
            pcr_select (Union[TPML_PCR_SELECTION, str]): PCR set to quote.
            qualifying_data (Union[TPM2B_DATA, bytes, str]): Data supplied by the caller.
            in_scheme (TPMT_SIG_SCHEME):  TPM2_Signing scheme to use if the scheme for signHandle is TPM2_ALG_NULL (optional).
                Defaults to TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL).
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ATTEST, TPMT_SIGNATURE] which is the quoted information, known as quoted and
            the signature over quoted.

        C Function: Esys_Quote

        TPM Command: TPM2_Quote
        """

        _check_handle_type(sign_handle, "sign_handle")
        _check_session_types(session1, session2, session3)

        qualifying_data_value = _get_value(
            qualifying_data, TPM2B_DATA, "qualifying_data"
        )

        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")

        PCRselect_value = _get_value(pcr_select, TPML_PCR_SELECTION, "pcr_select")

        password_auth = self._password_auth(
            "quote", sign_handle, (session1, session2, session3)
        )
        result = self._ctx.quote(
            sign_handle,
            qualifying_data_value,
            in_scheme_value,
            PCRselect_value,
            password_auth,
        )
        _require_result(result, "quote")
        return (
            TPM2B_ATTEST(result[0]),
            TPMT_SIGNATURE(result[1]),
        )

    @_requires_open
    def get_session_audit_digest(
        self,
        sign_handle: ESYS_TR,
        session_handle: ESYS_TR,
        qualifying_data: Union[TPM2B_DATA, bytes, str],
        in_scheme: TPMT_SIG_SCHEME = TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL),
        privacy_admin_handle: ESYS_TR = ESYS_TR.ENDORSEMENT,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ATTEST, TPMT_SIGNATURE]:
        """Invoke the TPM2_GetSessionAuditDigest command.

        This function invokes the TPM2_GetSessionAuditDigest command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sign_handle (ESYS_TR): Handle of the signing key.
            session_handle (ESYS_TR): Handle of the audit session.
            qualifying_data (Union[TPM2B_DATA, bytes, str]): User-provided qualifying data - may be
                zero-length.
            in_scheme (TPMT_SIG_SCHEME): TPM2_Signing scheme to use if the scheme for signHandle is
                TPM2_ALG_NULL (optional). Defaults to TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL).
            privacy_admin_handle (ESYS_TR): TPM2_Handle of the privacy administrator must be ESYS_TR.ENDORSEMENT.
                Defaults to ESYS_TR.ENDORSEMENT (optional).
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ATTEST, TPMT_SIGNATURE] which is the audit information that was signed, known as audit_info,
            and the signature over audit_info.

        C Function: Esys_GetSessionAuditDigest

        TPM Command: TPM2_GetSessionAuditDigest
        """

        _check_handle_type(session_handle, "session_handle")
        _check_handle_type(
            privacy_admin_handle,
            "privacy_admin_handle",
            expected=[ESYS_TR.ENDORSEMENT],
        )
        _check_handle_type(sign_handle, "sign_handle")
        _check_session_types(session1, session2, session3)

        qualifying_data_value = _get_value(
            qualifying_data, TPM2B_DATA, "qualifying_data", allow_none=True
        )

        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")

        auths = self._password_auths(
            "get_session_audit_digest",
            (privacy_admin_handle, sign_handle),
            (session1, session2, session3),
        )
        if qualifying_data_value is None:
            qualifying_data_value = TPM2B_DATA()
        result = self._ctx.get_session_audit_digest(
            privacy_admin_handle,
            sign_handle,
            session_handle,
            qualifying_data_value,
            in_scheme_value,
            auths,
        )
        _require_result(result, "get_session_audit_digest")
        return (
            TPM2B_ATTEST(result[0]),
            TPMT_SIGNATURE(result[1]),
        )

    @_requires_open
    def get_command_audit_digest(
        self,
        sign_handle: ESYS_TR,
        qualifying_data: Union[TPM2B_DATA, bytes, str],
        in_scheme: TPMT_SIG_SCHEME = TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL),
        privacy_handle: ESYS_TR = ESYS_TR.ENDORSEMENT,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ATTEST, TPMT_SIGNATURE]:
        """Invoke the TPM2_GetCommandAuditDigest command.

        This function invokes the TPM2_GetCommandAuditDigest command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sign_handle (ESYS_TR): Handle of the signing key.
            qualifying_data (Union[TPM2B_DATA, bytes, str]): Other data to associate with this audit digest.
            in_scheme (TPMT_SIG_SCHEME): TPM2_Signing scheme to use if the scheme for signHandle is
                TPM2_ALG_NULL (optional). Defaults to TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL).
            privacy_handle (ESYS_TR): TPM2_Handle of the privacy administrator must be ESYS_TR.ENDORSEMENT.
                Defaults to ESYS_TR.ENDORSEMENT (optional).
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ATTEST, TPMT_SIGNATURE] which is the audit information that was signed, known as audit_info,
            and the signature over audit_info.

        C Function: Esys_GetCommandAuditDigest

        TPM Command: TPM2_GetCommandAuditDigest
        """

        _check_handle_type(
            privacy_handle, "privacy_handle", expected=[ESYS_TR.ENDORSEMENT]
        )
        _check_handle_type(sign_handle, "sign_handle")
        _check_session_types(session1, session2, session3)

        qualifying_data_value = _get_value(
            qualifying_data, TPM2B_DATA, "qualifying_data", allow_none=True
        )

        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")

        auths = self._password_auths(
            "get_command_audit_digest",
            (privacy_handle, sign_handle),
            (session1, session2, session3),
        )
        if qualifying_data_value is None:
            qualifying_data_value = TPM2B_DATA()
        result = self._ctx.get_command_audit_digest(
            privacy_handle,
            sign_handle,
            qualifying_data_value,
            in_scheme_value,
            auths,
        )
        _require_result(result, "get_command_audit_digest")
        return (
            TPM2B_ATTEST(result[0]),
            TPMT_SIGNATURE(result[1]),
        )

    @_requires_open
    def get_time(
        self,
        sign_handle: ESYS_TR,
        qualifying_data: Union[TPM2B_DATA, bytes, str],
        in_scheme: TPMT_SIG_SCHEME = TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL),
        privacy_admin_handle: ESYS_TR = ESYS_TR.ENDORSEMENT,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ATTEST, TPMT_SIGNATURE]:
        """Invoke the TPM2_GetTime command.

        This function invokes the TPM2_GetTime command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sign_handle (ESYS_TR): Handle of the signing key.
            qualifying_data (Union[TPM2B_DATA, bytes, str]): Other data to associate with this audit digest.
            in_scheme (TPMT_SIG_SCHEME): TPM2_Signing scheme to use if the scheme for signHandle is
                TPM2_ALG_NULL (optional). Defaults to TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL).
            privacy_admin_handle (ESYS_TR): TPM2_Handle of the privacy administrator must be ESYS_TR.ENDORSEMENT.
                Defaults to ESYS_TR.ENDORSEMENT (optional).
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ATTEST, TPMT_SIGNATURE] Standard TPM-generated attestation block, known as time_info, and
            the signature over time_info respectively.

        C Function: Esys_GetTime

        TPM Command: TPM2_GetTime
        """

        _check_handle_type(
            privacy_admin_handle, "privacy_admin_handle", expected=[ESYS_TR.ENDORSEMENT]
        )
        _check_handle_type(sign_handle, "sign_handle")
        _check_session_types(session1, session2, session3)

        qualifying_data_value = _get_value(
            qualifying_data, TPM2B_DATA, "qualifying_data", allow_none=True
        )

        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")

        auths = self._password_auths(
            "get_time",
            (privacy_admin_handle, sign_handle),
            (session1, session2, session3),
        )
        if qualifying_data_value is None:
            qualifying_data_value = TPM2B_DATA()
        result = self._ctx.get_time(
            privacy_admin_handle,
            sign_handle,
            qualifying_data_value,
            in_scheme_value,
            auths,
        )
        _require_result(result, "get_time")
        return (
            TPM2B_ATTEST(result[0]),
            TPMT_SIGNATURE(result[1]),
        )

    @_requires_open
    def certify_x509(
        self,
        object_handle: ESYS_TR,
        sign_handle: ESYS_TR,
        partial_certificate: TPM2B_MAX_BUFFER,
        in_scheme: TPMT_SIG_SCHEME = TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL),
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_MAX_BUFFER, TPM2B_DIGEST, TPMT_SIGNATURE]:
        """Invoke the TPM2_CertifyX509 command.

        This function invokes the TPM2_CertifyX509 command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            object_handle (ESYS_TR): Handle of the object to be certified.
            sign_handle (ESYS_TR): Handle of the key used to sign the attestation structure.
            partial_certificate (TPM2B_MAX_BUFFER): A DER encoded partial certificate.
            in_scheme: (TPMT_SIG_SCHEME): The signing scheme to be used (optional), Defaults to a TPM2_ALG.NULL scheme.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_MAX_BUFFER, TPM2B_DIGEST, TPMT_SIGNATURE] which contains the DER encoded data,
            the signed digest and the signature.

        C Function: Esys_CertifyX509

        TPM Command: TPM2_CertifyX509
        """
        _check_handle_type(object_handle, "object_handle")
        _check_handle_type(sign_handle, "sign_handle")
        _check_session_types(session1, session2, session3)

        reserved = TPM2B_DATA()
        reserved_value = _get_value(reserved, TPM2B_DATA, "reserved")
        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")
        partial_certificate_value = _get_value(
            partial_certificate, TPM2B_MAX_BUFFER, "partial_certificate"
        )

        password_auths = self._password_auths(
            "certify_x509", (object_handle, sign_handle), (session1, session2, session3)
        )
        result = self._ctx.certify_x509(
            object_handle,
            sign_handle,
            reserved_value,
            in_scheme_value,
            partial_certificate_value,
            password_auths,
        )
        _require_result(result, "certify_x509")
        return (
            TPM2B_MAX_BUFFER(result[0]),
            TPM2B_DIGEST(result[1]),
            TPMT_SIGNATURE(result[2]),
        )

    @_requires_open
    def commit(
        self,
        sign_handle: ESYS_TR,
        p1: TPM2B_ECC_POINT,
        s2: Union[TPM2B_SENSITIVE_DATA, bytes, str],
        y2: Union[TPM2B_ECC_PARAMETER, bytes, str],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ECC_POINT, TPM2B_ECC_POINT, TPM2B_ECC_POINT, int]:
        """Invoke the TPM2_Commit command.

        This function invokes the TPM2_Commit command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sign_handle (ESYS_TR): Handle of the key that will be used in the signing
                operation
            p1 (TPM2B_ECC_POINT): A point (M) on the curve used by signHandle.
            s2 (Union[TPM2B_SENSITIVE_DATA, bytes, str]): Octet array used to derive x-coordinate of a base point.
            y2 (Union[TPM2B_ECC_PARAMETER, bytes, str]): Y coordinate of the point associated with s2.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ECC_POINT, TPM2B_ECC_POINT, TPM2B_ECC_POINT, int] which is the K point as
            ECC point K := [ds](x2, y2), the L point as L := [r](x2, y2), the E point as E := [r]P1
            and the counter value respectively.

        C Function: Esys_Commit

        TPM Command: TPM2_Commit
        """
        _check_handle_type(sign_handle, "sign_handle")
        _check_session_types(session1, session2, session3)

        P1_value = _get_value(p1, TPM2B_ECC_POINT, "p1")
        s2_value = _get_value(s2, TPM2B_SENSITIVE_DATA, "s2")
        y2_value = _get_value(y2, TPM2B_ECC_PARAMETER, "y2")

        password = self._password_auth(
            "commit", sign_handle, (session1, session2, session3)
        )
        result = self._ctx.commit(sign_handle, P1_value, s2_value, y2_value, password)
        _require_result(result, "commit")
        return (
            TPM2B_ECC_POINT(result[0]),
            TPM2B_ECC_POINT(result[1]),
            TPM2B_ECC_POINT(result[2]),
            result[3],
        )

    @_requires_open
    def ec_ephemeral(
        self,
        curve_id: TPM2_ECC_CURVE,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ECC_POINT, int]:
        """Invoke the TPM2_EC_Ephemeral command.

        This function invokes the TPM2_EC_Ephemeral command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            curve_id (TPM2_ECC_CURVE): The curve for the computed ephemeral point.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            :A Tuple[TPM2B_ECC_POINT, int] which is the Ephemeral public key Q := [r]G, known as Q,
            and the least-significant 16 bits of commitCount.

        C Function: Esys_EC_Ephemeral

        TPM Command: TPM2_EC_Ephemeral
        """

        _check_friendly_int(curve_id, "curve_id", TPM2_ECC_CURVE)
        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            point, counter = self._ctx.ec_ephemeral(curve_id)
            return TPM2B_ECC_POINT(point), counter

        _unsupported("ec_ephemeral")

    @_requires_open
    def verify_signature(
        self,
        key_handle: ESYS_TR,
        digest: Union[TPM2B_DIGEST, bytes, str],
        signature: TPMT_SIGNATURE,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPMT_TK_VERIFIED:
        """Invoke the TPM2_VerifySignature command.

        This function invokes the TPM2_VerifySignature command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR): Handle of public key that will be used in the validation.
            digest (Union[TPM2B_DIGEST, bytes, str]): Digest of the signed message.
            signature (TPMT_SIGNATURE): Signature to be tested.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPMT_TK_VERIFIED on successful verification of the signature.

        C Function: Esys_VerifySignature

        TPM Command: TPM2_VerifySignature
        """
        _check_handle_type(key_handle, "key_handle")
        _check_session_types(session1, session2, session3)

        digest_value = _get_value(digest, TPM2B_DIGEST, "digest")
        signature_value = _get_value(signature, TPMT_SIGNATURE, "signature")

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.verify_signature(
                key_handle, digest_value, signature_value
            )
            if result is not None:
                return TPMT_TK_VERIFIED(result[0])

        _unsupported("verify_signature")

    @_requires_open
    def sign(
        self,
        key_handle: ESYS_TR,
        digest: Union[TPM2B_DIGEST, bytes, str],
        in_scheme: TPMT_SIG_SCHEME,
        validation: Optional[TPMT_TK_HASHCHECK] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPMT_SIGNATURE:
        """Invoke the TPM2_Sign command.

        This function invokes the TPM2_Sign command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR):
            digest (Union[TPM2B_DIGEST, bytes, str]): Digest to be signed.
            in_scheme (TPMT_SIG_SCHEME): TPM2_Signing scheme to use if the scheme for keyHandle is TPM2_ALG_NULL.
            validation (TPMT_TK_HASHCHECK, optional): Proof that digest was created by the TPM, defaults to NULL ticket.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPMT_SIGNATURE the signature.

        C Function: Esys_Sign

        TPM Command: TPM2_Sign
        """

        _check_handle_type(key_handle, "key_handle")
        _check_session_types(session1, session2, session3)

        if validation is None:
            validation = TPMT_TK_HASHCHECK(
                tag=TPM2_ST.HASHCHECK, hierarchy=TPM2_RH.NULL
            )

        digest_value = _get_value(digest, TPM2B_DIGEST, "digest")
        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")
        validation_value = _get_value(validation, TPMT_TK_HASHCHECK, "validation")

        password_auth = self._password_auth(
            "sign", key_handle, (session1, session2, session3)
        )
        result = self._ctx.sign(
            key_handle,
            digest_value,
            in_scheme_value,
            validation_value,
            password_auth,
        )
        _require_result(result, "sign")
        return TPMT_SIGNATURE(result[0])

    @_requires_open
    def set_command_code_audit_status(
        self,
        audit_alg: TPM2_ALG,
        set_list: TPML_CC,
        clear_list: TPML_CC,
        auth: ESYS_TR = ESYS_TR.OWNER,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_SetCommandCodeAuditStatus command.

        This function invokes the TPM2_SetCommandCodeAuditStatus command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            audit_alg (TPM2_ALG): TPM2_Hash algorithm for the audit digest; if TPM2_ALG_NULL,
                then the hash is not changed.
            set_list (TPML_CC): List of commands that will be added to those that will be audited.
            clear_list (TPML_CC): List of commands that will no longer be audited.
            auth (ESYS_TR): ESYS_TR.OWNER or ESYS_TR.PLATFORM+{PP} (optional). Default to ESYS_TR.OWNER
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_SetCommandCodeAuditStatus

        TPM Command: TPM2_SetCommandCodeAuditStatus
        """
        _check_handle_type(auth, "auth", expected=[ESYS_TR.OWNER, ESYS_TR.PLATFORM])

        _check_friendly_int(audit_alg, "audit_alg", TPM2_ALG)

        _check_session_types(session1, session2, session3)

        set_list_value = _get_value(set_list, TPML_CC, "set_list")
        clear_list_value = _get_value(clear_list, TPML_CC, "digest")

        password = self._password_auth(
            "set_command_code_audit_status", auth, (session1, session2, session3)
        )
        result = self._ctx.hierarchy_fields(
            TPM2_CC.SetCommandCodeAuditStatus,
            auth,
            (
                (set_list_value, "TPML_CC"),
                (clear_list_value, "TPML_CC"),
            ),
            password,
            prefix=int(audit_alg).to_bytes(2, "big"),
        )
        _require_result(result, "set_command_code_audit_status")
        return

    @_requires_open
    def pcr_extend(
        self,
        pcr_handle: ESYS_TR,
        digests: TPML_DIGEST_VALUES,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PCR_Extend command.

        This function invokes the TPM2_PCR_Extend command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            pcr_handle (ESYS_TR): Handle of the PCR.
            digests (TPML_DIGEST_VALUES): List of tagged digest values to be extended.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PCR_Extend

        TPM Command: TPM2_PCR_Extend
        """

        _check_handle_type(pcr_handle, "pcr_handle")

        digests_value = _get_value(digests, TPML_DIGEST_VALUES, "digests")

        _check_session_types(session1, session2, session3)

        password = self._password_auth(
            "pcr_extend", pcr_handle, (session1, session2, session3)
        )
        if self._ctx.pcr_extend(pcr_handle, digests_value, password):
            return

        _unsupported("pcr_extend")

    @_requires_open
    def pcr_event(
        self,
        pcr_handle: ESYS_TR,
        event_data: Union[TPM2B_EVENT, bytes, str],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPML_DIGEST_VALUES:
        """Invoke the TPM2_PCR_Event command.

        This function invokes the TPM2_PCR_Event command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            pcr_handle (ESYS_TR): Handle of the PCR.
            event_data (Union[TPM2B_EVENT, bytes, str]): The event data.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPML_DIGEST_VALUES the digests.

        C Function: Esys_PCR_Event

        TPM Command: TPM2_PCR_Event
        """

        _check_session_types(session1, session2, session3)

        _check_handle_type(pcr_handle, "pcr_handle")

        event_data_value = _get_value(event_data, TPM2B_EVENT, "event_data")

        password = self._password_auth(
            "pcr_event", pcr_handle, (session1, session2, session3)
        )
        result = self._ctx.pcr_event(pcr_handle, event_data_value, password)
        _require_result(result, "pcr_event")
        return TPML_DIGEST_VALUES(result[0])

    @_requires_open
    def pcr_read(
        self,
        pcr_selection_in: Union[TPML_PCR_SELECTION, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[int, TPML_PCR_SELECTION, TPML_DIGEST]:
        """Invoke the TPM2_PCR_Read command.

        This function invokes the TPM2_PCR_Read command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            pcr_selection_in (Union[TPML_PCR_SELECTION, str]): The selection of PCR to read.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[int, TPML_PCR_SELECTION, TPML_DIGEST] of the current value of the PCR update counter,
            the digests The PCR in the returned list and the contents of the PCR indicated in TPML_PCR_SELECTION.

        C Function: Esys_PCR_Read

        TPM Command: TPM2_PCR_Read
        """
        _check_session_types(session1, session2, session3)

        pcr_selection_in_value = _get_value(
            pcr_selection_in, TPML_PCR_SELECTION, "pcr_selection_in"
        )

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            update_counter, selection_out, values = self._ctx.pcr_read(
                pcr_selection_in_value
            )
            return (
                update_counter,
                TPML_PCR_SELECTION(selection_out),
                TPML_DIGEST(values),
            )

        _unsupported("pcr_read")

    @_requires_open
    def pcr_allocate(
        self,
        pcr_allocation: Union[TPML_PCR_SELECTION, str],
        auth_handle: ESYS_TR = ESYS_TR.PLATFORM,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[bool, int, int, int]:
        """Invoke the TPM2_PCR_Allocate command.

        This function invokes the TPM2_PCR_Allocate command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            pcr_allocation (Union[TPML_PCR_SELECTION, str]): The requested allocation.
            auth_handle (ESYS_TR): ESYS_TR.PLATFORM+{PP} (optional). Defaults to ESYS_TR.PLATFORM.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[bool, int, int, int] of True if the allocation succeeded, the maximum number of PCR that
            may be in a bank, the number of octets required to satisfy the request, and number of octets available
            (Computed before the allocation) respectively.

        C Function: Esys_PCR_Allocate

        TPM Command: TPM2_PCR_Allocate
        """
        _check_handle_type(auth_handle, "auth_handle", expected=[ESYS_TR.PLATFORM])
        _check_session_types(session1, session2, session3)

        pcr_allocation_value = _get_value(
            pcr_allocation, TPML_PCR_SELECTION, "pcr_allocation"
        )

        password = self._password_auth(
            "pcr_allocate", auth_handle, (session1, session2, session3)
        )
        result = self._ctx.pcr_allocate(auth_handle, pcr_allocation_value, password)
        _require_result(result, "pcr_allocate")
        return result

    @_requires_open
    def pcr_set_auth_policy(
        self,
        auth_policy: Union[TPM2B_DIGEST, bytes, str],
        hash_alg: TPM2_ALG,
        pcr_num: ESYS_TR,
        auth_handle: ESYS_TR = ESYS_TR.PLATFORM,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PCR_SetAuthPolicy command.

        This function invokes the TPM2_PCR_SetAuthPolicy command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_policy (Union[TPM2B_DIGEST, bytes, str]): The desired authPolicy.
            hash_alg (TPM2_ALG): The hash algorithm of the policy.
            pcr_num (ESYS_TR): The PCR for which the policy is to be set.
            auth_handle (ESYS_TR): ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.PLATFORM.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PCR_SetAuthPolicy

        TPM Command: TPM2_PCR_SetAuthPolicy
        """

        _check_handle_type(auth_handle, "auth_handle", expected=[ESYS_TR.PLATFORM])

        _check_friendly_int(hash_alg, "hash_alg", TPM2_ALG)
        _check_friendly_int(pcr_num, "pcr_num", ESYS_TR)

        auth_policy_value = _get_value(auth_policy, TPM2B_DIGEST, "auth_policy")

        _check_session_types(session1, session2, session3)

        if (session1, session2, session3) == (
            ESYS_TR.PASSWORD,
            ESYS_TR.NONE,
            ESYS_TR.NONE,
        ):
            self._ctx.pcr_set_auth_policy(
                auth_handle, auth_policy_value, hash_alg, pcr_num
            )
            return

        _unsupported("pcr_set_auth_policy")

    @_requires_open
    def pcr_set_auth_value(
        self,
        pcr_handle: ESYS_TR,
        auth: Union[TPM2B_DIGEST, bytes, str],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PCR_SetAuthValue command.

        This function invokes the TPM2_PCR_SetAuthValue command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            pcr_handle (ESYS_TR): Handle for a PCR that may have an authorization value set.
            auth (Union[TPM2B_DIGEST, bytes, str]): The desired authorization value.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PCR_SetAuthValue

        TPM Command: TPM2_PCR_SetAuthValue
        """

        _check_friendly_int(pcr_handle, "pcr_handle", ESYS_TR)

        auth_value = _get_value(auth, TPM2B_DIGEST, "auth")

        _check_session_types(session1, session2, session3)

        if (session1, session2, session3) == (
            ESYS_TR.PASSWORD,
            ESYS_TR.NONE,
            ESYS_TR.NONE,
        ) and self._ctx.pcr_set_auth_value(pcr_handle, auth_value):
            return

        _unsupported("pcr_set_auth_value")

    @_requires_open
    def pcr_reset(
        self,
        pcr_handle: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PCR_Reset command.

        This function invokes the TPM2_PCR_Reset command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            pcr_handle (ESYS_TR): The PCR to reset.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PCR_Reset

        TPM Command: TPM2_PCR_Reset
        """

        _check_friendly_int(pcr_handle, "pcr_handle", ESYS_TR)

        _check_session_types(session1, session2, session3)

        password = self._password_auth(
            "pcr_reset", pcr_handle, (session1, session2, session3)
        )
        if self._ctx.pcr_reset(pcr_handle, password):
            return

        _unsupported("pcr_reset")

    @_requires_open
    def policy_signed(
        self,
        auth_object: ESYS_TR,
        policy_session: ESYS_TR,
        auth: TPMT_SIGNATURE,
        nonce_tpm: Union[TPM2B_NONCE, bytes, str] = TPM2B_NONCE(),
        cp_hash_a: Union[TPM2B_DIGEST, bytes, str] = TPM2B_DIGEST(),
        policy_ref: Union[TPM2B_NONCE, bytes, str] = TPM2B_NONCE(),
        expiration: int = TPM2_MAX_EXPIRATION,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_TIMEOUT, TPMT_TK_AUTH]:
        """Invoke the TPM2_PolicySigned command.

        This function invokes the TPM2_PolicySigned command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_object (ESYS_TR): Handle for a key that will validate the signature.
            policy_session (ESYS_TR): Handle for the policy session being extended.
            auth (TPMT_SIGNATURE): Signed authorization (not optional).
            nonce_tpm (Union[TPM2B_NONCE, bytes, str]): The policy nonce for the session (optional). Defaults to an empty buffer.
            cp_hash_a (Union[TPM2B_DIGEST, bytes, str]): Digest of the command parameters to which this
                authorization is limited (optional). Defaults to an empty buffer.
            policy_ref (Union[TPM2B_NONCE, bytes, str]): policyRef A reference to a policy relating to the authorization
                - may be the Empty Buffer (optional). Defaults to an empty buffer.
            expiration (int): Time when authorization will expire, measured in seconds from the time that nonceTPM was
                generated (optional). Defaults to the max expiration value.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_TIMEOUT, TPMT_TK_AUTH] which is the timeout, an implementation-specific time value,
            used to indicate to the TPM when the ticket expires and the policy_ticket, a which is produced if
            the command succeeds and expiration in the command was non-zero; this ticket will use the
            TPMT_ST_AUTH_SIGNED structure tag. See 23.2.5.

        C Function: Esys_PolicySigned

        TPM Command: TPM2_PolicySigned
        """

        _check_handle_type(auth_object, "auth_object")

        _check_handle_type(policy_session, "policy_session")

        if not isinstance(expiration, int):
            raise TypeError(
                f"expected expiration to be type int, got {type(expiration)}"
            )

        _check_session_types(session1, session2, session3)

        nonce_tpm_value = _get_value(nonce_tpm, TPM2B_NONCE, "nonce_tpm")
        cp_hash_a_value = _get_value(cp_hash_a, TPM2B_DIGEST, "cp_hash_a")
        policy_ref_value = _get_value(policy_ref, TPM2B_NONCE, "policy_ref")
        auth_value = _get_value(auth, TPMT_SIGNATURE, "auth")

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.policy_signed(
                auth_object,
                policy_session,
                nonce_tpm_value,
                cp_hash_a_value,
                policy_ref_value,
                expiration,
                auth_value,
            )
            if result is not None:
                return (
                    TPM2B_TIMEOUT(result[0]),
                    TPMT_TK_AUTH(result[1]),
                )

        _unsupported("policy_signed")

    @_requires_open
    def policy_secret(
        self,
        auth_handle: ESYS_TR,
        policy_session: ESYS_TR,
        nonce_tpm: Union[TPM2B_NONCE, bytes, str] = TPM2B_NONCE(),
        cp_hash_a: Union[TPM2B_DIGEST, bytes, str] = TPM2B_DIGEST(),
        policy_ref: Union[TPM2B_NONCE, bytes, str] = TPM2B_NONCE(),
        expiration: int = TPM2_MAX_EXPIRATION,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_TIMEOUT, TPMT_TK_AUTH]:
        """Invoke the TPM2_PolicySecret command.

        This function invokes the TPM2_PolicySecret command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): Handle for an entity providing the authorization.
            policy_session (ESYS_TR): Handle for the policy session being extended.
            nonce_tpm (Union[TPM2B_NONCE, bytes, str]): The policy nonce for the session (optional). Defaults to an empty buffer.
            cp_hash_a (Union[TPM2B_DIGEST, bytes, str]): Digest of the command parameters to which this
                authorization is limited (optional). Defaults to an empty buffer.
            policy_ref (Union[TPM2B_NONCE, bytes, str]): policyRef A reference to a policy relating to the authorization
                - may be the Empty Buffer (optional). Defaults to an empty buffer.
            expiration (int): Time when authorization will expire, measured in seconds from the time that nonceTPM was
                generated (optional). Defaults to the max expiration value.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_TIMEOUT, TPMT_TK_AUTH] which is the timeout, an implementation-specific time value,
            used to indicate to the TPM when the ticket expires and the policy_ticket, a which is produced if
            the command succeeds and expiration in the command was non-zero; this ticket will use the
            TPMT_ST_AUTH_SIGNED structure tag. See 23.2.5.

        C Function: Esys_PolicySecret

        TPM Command: TPM2_PolicySecret
        """

        _check_handle_type(policy_session, "policy_session")

        if not isinstance(expiration, int):
            raise TypeError(
                f"expected expiration to be type int, got {type(expiration)}"
            )

        _check_handle_type(auth_handle, "auth_handle")

        _check_session_types(session1, session2, session3)

        nonce_tPM_value = _get_value(nonce_tpm, TPM2B_NONCE, "nonce_tpm")
        cp_hash_a_value = _get_value(cp_hash_a, TPM2B_DIGEST, "cp_hash_a")
        policy_ref_value = _get_value(policy_ref, TPM2B_NONCE, "policy_ref")

        password = self._password_auth(
            "policy_secret", auth_handle, (session1, session2, session3)
        )
        result = self._ctx.policy_secret(
            auth_handle,
            policy_session,
            nonce_tPM_value,
            cp_hash_a_value,
            policy_ref_value,
            expiration,
            password,
        )
        _require_result(result, "policy_secret")
        return (
            TPM2B_TIMEOUT(result[0]),
            TPMT_TK_AUTH(result[1]),
        )

    @_requires_open
    def policy_ticket(
        self,
        policy_session: ESYS_TR,
        timeout: TPM2B_TIMEOUT,
        auth_name: Union[TPM2B_NAME, bytes, str],
        ticket: TPMT_TK_AUTH,
        cp_hash_a: Union[TPM2B_DIGEST, bytes, str] = TPM2B_DIGEST(),
        policy_ref: Union[TPM2B_NONCE, bytes, str] = TPM2B_NONCE(),
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyTicket command.

        This function invokes the TPM2_PolicyTicket command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            timeout (TPM2B_TIMEOUT): Time when authorization will expire.
            auth_name (Union[TPM2B_NAME, bytes, str]): Name of the object that provided the authorization.
            ticket (TPMT_TK_AUTH): An authorization ticket returned by the TPM in response to a
                TPM2_PolicySigned() or TPM2_PolicySecret().
            cp_hash_a (Union[TPM2B_DIGEST, bytes, str]): Digest of the command parameters to which this
                authorization is limited (optional). Defaults to an empty buffer.
            policy_ref (Union[TPM2B_NONCE, bytes, str]): policyRef A reference to a policy relating to the authorization
                - may be the Empty Buffer (optional). Defaults to an empty buffer.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyTicket

        TPM Command: TPM2_PolicyTicket
        """
        _check_handle_type(policy_session, "policy_session")

        _check_session_types(session1, session2, session3)

        timeout_value = _get_value(timeout, TPM2B_TIMEOUT, "timeout")
        cp_hash_a_value = _get_value(cp_hash_a, TPM2B_DIGEST, "cp_hash_a")
        policy_ref_value = _get_value(policy_ref, TPM2B_NONCE, "policy_ref")
        auth_name_value = _get_value(auth_name, TPM2B_NAME, "auth_name")
        ticket_value = _get_value(ticket, TPMT_TK_AUTH, "ticket")

        if self._pure_policy_command(
            TPM2_CC.PolicyTicket,
            policy_session,
            (session1, session2, session3),
            (
                (timeout_value, "TPM2B_TIMEOUT"),
                (cp_hash_a_value, "TPM2B_DIGEST"),
                (policy_ref_value, "TPM2B_NONCE"),
                (auth_name_value, "TPM2B_NAME"),
                (ticket_value, "TPMT_TK_AUTH"),
            ),
        ):
            return

        _unsupported("policy_ticket")

    @_requires_open
    def policy_or(
        self,
        policy_session: ESYS_TR,
        p_hash_list: TPML_DIGEST,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyOr command.

        This function invokes the TPM2_PolicyOr command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            p_hash_list (TPML_DIGEST): The list of hashes to check for a match.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyOr

        TPM Command: TPM2_PolicyOr
        """

        _check_handle_type(policy_session, "policy_session")

        _check_session_types(session1, session2, session3)

        p_hash_list_value = _get_value(p_hash_list, TPML_DIGEST, "p_hash_list")

        if self._pure_policy_command(
            TPM2_CC.PolicyOR,
            policy_session,
            (session1, session2, session3),
            ((p_hash_list_value, "TPML_DIGEST"),),
        ):
            return

        _unsupported("policy_or")

    @_requires_open
    def policy_pcr(
        self,
        policy_session: ESYS_TR,
        pcr_digest: Union[TPM2B_DIGEST, bytes, str, None],
        pcrs: Union[TPML_PCR_SELECTION, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyPCR command.

        This function invokes the TPM2_PolicyPCR command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            pcr_digest (Union[TPM2B_DIGEST, bytes, str, None]): Expected digest value of the selected PCR
                using the hash algorithm of the session; may be zero length or None.
            pcrs (Union[TPML_PCR_SELECTION, str]): The PCR to include in the check digest.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyPCR

        TPM Command: TPM2_PolicyPCR
        """

        _check_handle_type(policy_session, "policy_session")

        _check_session_types(session1, session2, session3)

        pcr_digest_value = _get_value(
            pcr_digest, TPM2B_DIGEST, "pcr_digest", allow_none=True
        )
        pcrs_value = _get_value(pcrs, TPML_PCR_SELECTION, "pcrs")

        pure_pcr_digest = (
            TPM2B_DIGEST() if pcr_digest_value is None else pcr_digest_value
        )
        if self._pure_policy_command(
            TPM2_CC.PolicyPCR,
            policy_session,
            (session1, session2, session3),
            (
                (pure_pcr_digest, "TPM2B_DIGEST"),
                (pcrs_value, "TPML_PCR_SELECTION"),
            ),
        ):
            return

        _unsupported("policy_pcr")

    @_requires_open
    def policy_locality(
        self,
        policy_session: ESYS_TR,
        locality: int,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyLocality command.

        This function invokes the TPM2_PolicyLocality command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            locality (int): The allowed localities for the policy.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyLocality

        TPM Command: TPM2_PolicyLocality
        """

        _check_handle_type(policy_session, "policy_session")

        _check_session_types(session1, session2, session3)

        if not isinstance(locality, int):
            raise TypeError(
                f"Expected locality to be of type TPMA_LOCALITY aka int, got {type(locality)}"
            )

        # Locality of 0-4 are indicated as bit index 0-4 being set. Localities 32-255 are
        # indicated as values. Thus locality of 0 is invalid, along with values greater than
        # 1 byte (255).
        if locality < 1 or locality > 255:
            raise ValueError(
                f"Expected locality to be in range of 1 - 255, got {locality}"
            )

        if self._pure_policy_command(
            TPM2_CC.PolicyLocality,
            policy_session,
            (session1, session2, session3),
            raw=bytes((locality,)),
        ):
            return

        _unsupported("policy_locality")

    @_requires_open
    def policy_nv(
        self,
        auth_handle: ESYS_TR,
        nv_index: ESYS_TR,
        policy_session: ESYS_TR,
        operand_b: TPM2B_OPERAND,
        operation: TPM2_EO,
        offset: int = 0,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyNV command.

        This function invokes the TPM2_PolicyNV command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): Handle indicating the source of the authorization value.
            nv_index (ESYS_TR): The NV Index of the area to read.
            policy_session (ESYS_TR): Handle for the policy session being extended.
            operand_b (TPM2B_OPERAND): The second operand.
            operation (TPM2_EO): The comparison to make.
            offset (int): The offset in the NV Index for the start of operand A. (optional). Defaults to 0.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyNV

        TPM Command: TPM2_PolicyNV
        """
        _check_handle_type(auth_handle, "auth_handle")
        _check_handle_type(nv_index, "nv_index")

        _check_handle_type(policy_session, "policy_session")

        operand_b_value = _get_value(operand_b, TPM2B_OPERAND, "operand_b")

        _check_friendly_int(operation, "operation", TPM2_EO)

        if not isinstance(offset, int):
            raise TypeError(f"Expected offset to be of type int, got {type(offset)}")

        _check_session_types(session1, session2, session3)

        password = self._password_auth(
            "policy_nv", auth_handle, (session1, session2, session3)
        )
        if self._ctx.policy_nv(
            TPM2_CC.PolicyNV,
            auth_handle,
            nv_index,
            policy_session,
            ((operand_b_value, "TPM2B_OPERAND"),),
            struct.pack(">HH", offset, int(operation)),
            password,
        ):
            return

        _unsupported("policy_nv")

    @_requires_open
    def policy_counter_timer(
        self,
        policy_session: ESYS_TR,
        operand_b: TPM2B_OPERAND,
        operation: TPM2_EO,
        offset: int = 0,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyCounterTimer command.

        This function invokes the TPM2_PolicyCounterTimer command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            operand_b (TPM2B_OPERAND): The second operand.
            operation (TPM2_EO): The comparison to make.
            offset (int): The offset in TPMS_TIME_INFO structure for the start of operand A. (optional).
                Defaults to 0.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyCounterTimer

        TPM Command: TPM2_PolicyCounterTimer
        """

        _check_handle_type(policy_session, "policy_session")

        operand_b_value = _get_value(operand_b, TPM2B_OPERAND, "operand_b")

        _check_friendly_int(operation, "operation", TPM2_EO)

        if not isinstance(offset, int):
            raise TypeError(f"Expected offset to be of type int, got {type(offset)}")

        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyCounterTimer,
            policy_session,
            (session1, session2, session3),
            ((operand_b_value, "TPM2B_OPERAND"),),
            struct.pack(">HH", offset, int(operation)),
        ):
            return

        _unsupported("policy_counter_timer")

    @_requires_open
    def policy_command_code(
        self,
        policy_session: ESYS_TR,
        code: TPM2_CC,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyCommandCode command.

        This function invokes the TPM2_PolicyCommandCode command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            code (TPM2_CC): The allowed commandCode.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyCommandCode

        TPM Command: TPM2_PolicyCommandCode
        """

        _check_handle_type(policy_session, "policy_session")
        _check_session_types(session1, session2, session3)
        _check_friendly_int(code, "code", TPM2_CC)

        if self._pure_policy_command(
            TPM2_CC.PolicyCommandCode,
            policy_session,
            (session1, session2, session3),
            raw=int(code).to_bytes(4, "big"),
        ):
            return

        _unsupported("policy_command_code")

    @_requires_open
    def policy_physical_presence(
        self,
        policy_session: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyPhysicalPresence command.

        This function invokes the TPM2_PolicyPhysicalPresence command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyPhysicalPresence

        TPM Command: TPM2_PolicyPhysicalPresence
        """

        _check_handle_type(policy_session, "policy_session")
        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyPhysicalPresence,
            policy_session,
            (session1, session2, session3),
        ):
            return

        _unsupported("policy_physical_presence")

    @_requires_open
    def policy_cp_hash(
        self,
        policy_session: ESYS_TR,
        cp_hash_a: Union[TPM2B_DIGEST, bytes, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyCpHash command.

        This function invokes the TPM2_PolicyCpHash command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            cp_hash_a (Union[TPM2B_DIGEST, bytes, str]): The cpHash added to the policy.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyCpHash

        TPM Command: TPM2_PolicyCpHash
        """

        _check_handle_type(policy_session, "policy_session")

        cp_hash_a_value = _get_value(cp_hash_a, TPM2B_DIGEST, "cp_hash_a")

        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyCpHash,
            policy_session,
            (session1, session2, session3),
            ((cp_hash_a_value, "TPM2B_DIGEST"),),
        ):
            return

        _unsupported("policy_cp_hash")

    @_requires_open
    def policy_name_hash(
        self,
        policy_session: ESYS_TR,
        name_hash: Union[TPM2B_DIGEST, bytes, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyNameHash command.

        This function invokes the TPM2_PolicyNameHash command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            name_hash (Union[TPM2B_DIGEST, bytes, str]): The digest to be added to the policy.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyNameHash

        TPM Command: TPM2_PolicyNameHash
        """
        _check_handle_type(policy_session, "policy_session")

        name_hash_value = _get_value(name_hash, TPM2B_DIGEST, "name_hash")

        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyNameHash,
            policy_session,
            (session1, session2, session3),
            ((name_hash_value, "TPM2B_DIGEST"),),
        ):
            return

        _unsupported("policy_name_hash")

    @_requires_open
    def policy_duplication_select(
        self,
        policy_session: ESYS_TR,
        object_name: Union[TPM2B_NAME, bytes, str],
        new_parent_name: Union[TPM2B_NAME, bytes, str],
        include_object: bool = False,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyDuplicationSelect command.

        This function invokes the TPM2_PolicyDuplicationSelect command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            object_name (Union[TPM2B_NAME, bytes, str]): The Name of the object to be duplicated.
            new_parent_name (Union[TPM2B_NAME, bytes, str]): The Name of the new parent.
            include_object (bool): If YES, the objectName will be included in the
                value in policySession->policyDigest, optional. Defaults to False.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyDuplicationSelect

        TPM Command: TPM2_PolicyDuplicationSelect
        """

        _check_handle_type(policy_session, "policy_session")

        object_name_value = _get_value(object_name, TPM2B_NAME, "object_name")
        new_parent_name_value = _get_value(
            new_parent_name, TPM2B_NAME, "new_parent_name"
        )

        if not isinstance(include_object, bool):
            raise TypeError(
                f"Expected include_object to be type bool, got {type(include_object)}"
            )

        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyDuplicationSelect,
            policy_session,
            (session1, session2, session3),
            (
                (object_name_value, "TPM2B_NAME"),
                (new_parent_name_value, "TPM2B_NAME"),
            ),
            bytes((include_object,)),
        ):
            return

        _unsupported("policy_duplication_select")

    @_requires_open
    def policy_authorize(
        self,
        policy_session: ESYS_TR,
        approved_policy: Union[TPM2B_DIGEST, bytes, str],
        key_sign: Union[TPM2B_NAME, bytes, str],
        check_ticket: TPMT_TK_VERIFIED,
        policy_ref: Union[TPM2B_NONCE, bytes, str] = TPM2B_NONCE(),
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyAuthorize command.

        This function invokes the TPM2_PolicyAuthorize command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            approved_policy (Union[TPM2B_DIGEST, bytes, str]): Digest of the policy being approved.
            key_sign (Union[TPM2B_NAME, bytes, str]): Name of a key that can sign a policy addition.
            check_ticket (TPMT_TK_VERIFIED): Ticket validating that approvedPolicy and policyRef
                were signed by keySign.
            policy_ref (Union[TPM2B_NONCE, bytes, str]): A policy qualifier (optional). Defaults to an empty buffer.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyAuthorize

        TPM Command: TPM2_PolicyAuthorize
        """

        _check_handle_type(policy_session, "policy_session")

        approved_policy_value = _get_value(
            approved_policy, TPM2B_DIGEST, "approved_policy"
        )
        policy_ref_value = _get_value(policy_ref, TPM2B_NONCE, "policy_ref")
        key_sign_value = _get_value(key_sign, TPM2B_NAME, "key_sign")
        check_ticket_value = _get_value(check_ticket, TPMT_TK_VERIFIED, "check_ticket")

        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyAuthorize,
            policy_session,
            (session1, session2, session3),
            (
                (approved_policy_value, "TPM2B_DIGEST"),
                (policy_ref_value, "TPM2B_NONCE"),
                (key_sign_value, "TPM2B_NAME"),
                (check_ticket_value, "TPMT_TK_VERIFIED"),
            ),
        ):
            return

        _unsupported("policy_authorize")

    @_requires_open
    def policy_auth_value(
        self,
        policy_session: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyAuthValue command.

        This function invokes the TPM2_PolicyAuthValue command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyAuthValue

        TPM Command: TPM2_PolicyAuthValue
        """

        _check_handle_type(policy_session, "policy_session")
        _check_session_types(session1, session2, session3)

        if all(
            command_session == ESYS_TR.NONE
            for command_session in (session1, session2, session3)
        ) and self._ctx.policy_auth_value(policy_session):
            return

        _unsupported("policy_auth_value")

    @_requires_open
    def policy_password(
        self,
        policy_session: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyPassword command.

        This function invokes the TPM2_PolicyPassword command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyPassword

        TPM Command: TPM2_PolicyPassword
        """

        _check_handle_type(policy_session, "policy_session")
        _check_session_types(session1, session2, session3)

        if all(
            command_session == ESYS_TR.NONE
            for command_session in (session1, session2, session3)
        ) and self._ctx.policy_password(policy_session):
            return

        _unsupported("policy_password")

    @_requires_open
    def policy_get_digest(
        self,
        policy_session: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_DIGEST:
        """Invoke the TPM2_PolicyGetDigest command.

        This function invokes the TPM2_PolicyGetDigest command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            The current value of the policySession->policyDigest as a TPM2B_DIGEST.

        C Function: Esys_PolicyGetDigest

        TPM Command: TPM2_PolicyGetDigest
        """
        _check_handle_type(policy_session, "policy_session")
        _check_session_types(session1, session2, session3)

        if all(
            command_session == ESYS_TR.NONE
            for command_session in (session1, session2, session3)
        ):
            digest = self._ctx.policy_get_digest(policy_session)
            if digest is not None:
                return TPM2B_DIGEST(digest)

        _unsupported("policy_get_digest")

    @_requires_open
    def policy_nv_written(
        self,
        policy_session: ESYS_TR,
        written_set: bool = True,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyNvWritten command.

        This function invokes the TPM2_PolicyNvWritten command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            written_set (bool): True if NV Index is required to have been written, False otherwise. Defaults to True.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyNvWritten

        TPM Command: TPM2_PolicyNvWritten
        """

        _check_handle_type(policy_session, "policy_session")

        if not isinstance(written_set, bool):
            raise TypeError(
                f"Expected written_set to be type bool, got {type(written_set)}"
            )

        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyNvWritten,
            policy_session,
            (session1, session2, session3),
            raw=bytes((written_set,)),
        ):
            return

        _unsupported("policy_nv_written")

    @_requires_open
    def policy_template(
        self,
        policy_session: ESYS_TR,
        template_hash: Union[TPM2B_DIGEST, bytes, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyTemplate command.

        This function invokes the TPM2_PolicyTemplate command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            policy_session (ESYS_TR): Handle for the policy session being extended.
            template_hash (Union[TPM2B_DIGEST, bytes, str]): The digest to be added to the policy.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyTemplate

        TPM Command: TPM2_PolicyTemplate
        """

        _check_handle_type(policy_session, "policy_session")

        template_hash_value = _get_value(template_hash, TPM2B_DIGEST, "template_hash")

        _check_session_types(session1, session2, session3)

        if self._pure_policy_command(
            TPM2_CC.PolicyTemplate,
            policy_session,
            (session1, session2, session3),
            ((template_hash_value, "TPM2B_DIGEST"),),
        ):
            return

        _unsupported("policy_template")

    @_requires_open
    def policy_authorize_nv(
        self,
        nv_index: ESYS_TR,
        policy_session: ESYS_TR,
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PolicyAuthorizeNV command.

        This function invokes the TPM2_PolicyAuthorizeNV command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index of the area to read.
            policy_session (ESYS_TR): Handle for the policy session being extended.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization value. Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PolicyAuthorizeNV

        TPM Command: TPM2_PolicyAuthorizeNV
        """

        if auth_handle is None:
            auth_handle = nv_index

        _check_handle_type(auth_handle, "auth_handle")
        _check_handle_type(nv_index, "nv_index")
        _check_handle_type(policy_session, "policy_session")

        _check_session_types(session1, session2, session3)

        password = self._password_auth(
            "policy_authorize_nv", auth_handle, (session1, session2, session3)
        )
        if self._ctx.policy_nv(
            TPM2_CC.PolicyAuthorizeNV,
            auth_handle,
            nv_index,
            policy_session,
            (),
            b"",
            password,
        ):
            return

        _unsupported("policy_authorize_nv")

    @_requires_open
    def create_primary(
        self,
        in_sensitive: Optional[TPM2B_SENSITIVE_CREATE],
        in_public: Union[TPM2B_PUBLIC, str] = "rsa2048",
        primary_handle: ESYS_TR = ESYS_TR.OWNER,
        outside_info: Union[TPM2B_DATA, bytes, str] = TPM2B_DATA(),
        creation_pcr: Union[TPML_PCR_SELECTION, str] = TPML_PCR_SELECTION(),
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[
        ESYS_TR, TPM2B_PUBLIC, TPM2B_CREATION_DATA, TPM2B_DIGEST, TPMT_TK_CREATION
    ]:
        """Invoke the TPM2_CreatePrimary command.

        This function invokes the TPM2_CreatePrimary command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            in_sensitive (TPM2B_SENSITIVE_CREATE): The sensitive data, see TPM 2.0 Part 1 Sensitive Values. Accepts
                None for an empty TPM2B_SENSITIVE_CREATE.
            in_public (Union[TPM2B_PUBLIC, str]): The public template. Defaults to "rsa2048".
            primary_handle (ESYS_TR): ESYS_TR.ENDORSEMENT, ESYS_TR.OWNER, ESYS_TR.PLATFORM or ESYS_TR.NULL.
                Defaults to ESYS_TR.OWNER.
            outside_info (Union[TPM2B_DATA, bytes, str]): Data that will be included in the creation data for
                this object to provide permanent, verifiable linkage between this object and some object owner data.
                Defaults to an empty TPM2B_DATA.
            creation_pcr (Union[TPML_PCR_SELECTION, str]): PCR that will be used in creation data. Defaults to an empty
                TPML_PCR_SELECTION().
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[ESYS_TR, TPM2B_PUBLIC, TPM2B_CREATION_DATA, TPM2B_DIGEST, TPMT_TK_CREATION] which is the ESYS_TR handle of ESYS resource for TPM2_HANDLE,
            the public portion of the created object, the creation data and digest of creation data using the nameAlg of
            of the object respectively.

        C Function: Esys_CreatePrimary

        TPM Command: TPM2_CreatePrimary
        """

        _check_session_types(session1, session2, session3)

        in_public_value = _get_value(
            in_public,
            TPM2B_PUBLIC,
            "in_public",
            objectAttributes=TPMA_OBJECT.DEFAULT_TPM2_TOOLS_CREATEPRIMARY_ATTRS,
        )

        if in_sensitive is None:
            in_sensitive = TPM2B_SENSITIVE_CREATE()
        in_sensitive_value = _get_value(
            in_sensitive, TPM2B_SENSITIVE_CREATE, "in_sensitive"
        )
        outside_info_value = _get_value(outside_info, TPM2B_DATA, "outside_info")
        creation_pCR_value = _get_value(
            creation_pcr, TPML_PCR_SELECTION, "creation_pcr"
        )

        password_auth = self._password_auth(
            "create_primary", primary_handle, (session1, session2, session3)
        )
        result = self._ctx.create_primary(
            primary_handle,
            in_sensitive_value,
            in_public_value,
            outside_info_value,
            creation_pCR_value,
            password_auth,
        )
        _require_result(result, "create_primary")
        handle, public, creation_data, creation_hash, ticket = result
        return (
            ESYS_TR(handle, ectx=self),
            TPM2B_PUBLIC(public),
            TPM2B_CREATION_DATA(creation_data),
            TPM2B_DIGEST(creation_hash),
            TPMT_TK_CREATION(ticket),
        )

    @_requires_open
    def hierarchy_control(
        self,
        auth_handle: ESYS_TR,
        enable: ESYS_TR,
        state: bool,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_HierarchyControl command.

        This function invokes the TPM2_HierarchyControl command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): ESYS_TR.ENDORSEMENT, ESYS_TR.OWNER or ESYS_TR.PLATFORM.
            enable (ESYS_TR): The enable being modified.
            state (bool): True if the enable should be SET, False if the enable should be CLEAR.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_HierarchyControl

        TPM Command: TPM2_HierarchyControl
        """

        _check_handle_type(
            auth_handle,
            "auth_handle",
            expected=(ESYS_TR.ENDORSEMENT, ESYS_TR.OWNER, ESYS_TR.PLATFORM),
        )

        _check_handle_type(
            enable,
            "enable",
            expected=(
                ESYS_TR.ENDORSEMENT,
                ESYS_TR.OWNER,
                ESYS_TR.PLATFORM,
                ESYS_TR.PLATFORM_NV,
            ),
        )
        enable = ESAPI._fixup_hierarchy(enable)

        if not isinstance(state, bool):
            raise TypeError(f"Expected state to be a bool, got {type(state)}")

        _check_session_types(session1, session2, session3)

        wire_enable = self._ctx._resource_handle(enable)
        if wire_enable is not None and self._pure_password_command(
            TPM2_CC.HierarchyControl,
            auth_handle,
            (session1, session2, session3),
            int(wire_enable).to_bytes(4, "big") + bytes((state,)),
        ):
            return

        _unsupported("hierarchy_control")

    @_requires_open
    def set_primary_policy(
        self,
        auth_handle: ESYS_TR,
        auth_policy: Union[TPM2B_DIGEST, bytes, str],
        hash_alg: TPM2_ALG,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_SetPrimaryPolicy command.

        This function invokes the TPM2_SetPrimaryPolicy command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): ESYS_TR.ENDORSEMENT, ESYS_TR.OWNER or ESYS_TR.PLATFORM.
            auth_policy (Union[TPM2B_DIGEST, bytes, str]): authPolicy An authorization policy digest; may be the
                empty buffer.
            hash_alg (TPM2_ALG): The hash algorithm to use for the policy.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_SetPrimaryPolicy

        TPM Command: TPM2_SetPrimaryPolicy
        """

        _check_handle_type(
            auth_handle,
            "auth_handle",
            expected=(ESYS_TR.ENDORSEMENT, ESYS_TR.OWNER, ESYS_TR.PLATFORM),
        )
        _check_session_types(session1, session2, session3)

        auth_policy_value = _get_value(auth_policy, TPM2B_DIGEST, "auth_policy")
        _check_friendly_int(hash_alg, "hash_alg", TPM2_ALG)

        password = self._password_auth(
            "set_primary_policy", auth_handle, (session1, session2, session3)
        )
        result = self._ctx.hierarchy_fields(
            TPM2_CC.SetPrimaryPolicy,
            auth_handle,
            ((auth_policy_value, "TPM2B_DIGEST"),),
            password,
            raw=int(hash_alg).to_bytes(2, "big"),
        )
        _require_result(result, "set_primary_policy")
        return

    @_requires_open
    def change_pps(
        self,
        auth_handle: ESYS_TR = ESYS_TR.PLATFORM,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_ChangePPS command.

        This function invokes the TPM2_ChangePPS command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.PLATFORM.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_ChangePPS

        TPM Command: TPM2_ChangePPS
        """

        _check_handle_type(auth_handle, "auth_handle", expected=(ESYS_TR.PLATFORM,))

        _check_session_types(session1, session2, session3)

        if self._pure_password_command(
            TPM2_CC.ChangePPS,
            auth_handle,
            (session1, session2, session3),
        ):
            return
        _unsupported("change_pps")

    @_requires_open
    def change_eps(
        self,
        auth_handle: ESYS_TR = ESYS_TR.PLATFORM,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_ChangeEPS command.

        This function invokes the TPM2_ChangeEPS command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.PLATFORM.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_ChangeEPS

        TPM Command: TPM2_ChangeEPS
        """

        _check_handle_type(auth_handle, "auth_handle", expected=(ESYS_TR.PLATFORM,))

        _check_session_types(session1, session2, session3)

        if self._pure_password_command(
            TPM2_CC.ChangeEPS,
            auth_handle,
            (session1, session2, session3),
        ):
            return
        _unsupported("change_eps")

    @_requires_open
    def clear(
        self,
        auth_handle: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_Clear command.

        This function invokes the TPM2_Clear command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): ESYS_TR.LOCKOUT or ESYS_TR.PLATFORM+{PP}.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_Clear

        TPM Command: TPM2_Clear
        """

        _check_handle_type(
            auth_handle, "auth_handle", expected=(ESYS_TR.PLATFORM, ESYS_TR.LOCKOUT)
        )

        _check_session_types(session1, session2, session3)

        if self._pure_password_command(
            TPM2_CC.Clear,
            auth_handle,
            (session1, session2, session3),
        ):
            return
        _unsupported("clear")

    @_requires_open
    def clear_control(
        self,
        auth: ESYS_TR,
        disable: bool,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_ClearControl command.

        This function invokes the TPM2_ClearControl command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth (ESYS_TR): ESYS_TR.LOCKOUT or ESYS_TR.PLATFORM+{PP}.
            disable (bool): True if the disableOwnerClear flag is to be SET, False if the flag is to be CLEAR.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_ClearControl

        TPM Command: TPM2_ClearControl
        """

        _check_handle_type(auth, "auth", expected=(ESYS_TR.PLATFORM, ESYS_TR.LOCKOUT))

        _check_session_types(session1, session2, session3)

        if not isinstance(disable, bool):
            raise TypeError(f"Expected disable to be a bool, got {type(disable)}")

        if self._pure_password_command(
            TPM2_CC.ClearControl,
            auth,
            (session1, session2, session3),
            bytes((disable,)),
        ):
            return
        _unsupported("clear_control")

    @_requires_open
    def hierarchy_change_auth(
        self,
        auth_handle: ESYS_TR,
        new_auth: Union[TPM2B_AUTH, bytes, str],
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_HierarchyChangeAuth command.

        This function invokes the TPM2_HierarchyChangeAuth command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): ESYS_TR.LOCKOUT, ESYS_TR.ENDORSEMENT, ESYS_TR.OWNER or ESYS_TR.PLATFORM+{PP}.
            new_auth (Union[TPM2B_AUTH, bytes, str]): New authorization value.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_HierarchyChangeAuth

        TPM Command: TPM2_HierarchyChangeAuth
        """

        _check_handle_type(
            auth_handle,
            "auth_handle",
            expected=(
                ESYS_TR.LOCKOUT,
                ESYS_TR.ENDORSEMENT,
                ESYS_TR.OWNER,
                ESYS_TR.PLATFORM,
            ),
        )

        _check_session_types(session1, session2, session3)

        new_auth_value = _get_value(new_auth, TPM2B_AUTH, "new_auth")

        if session2 == ESYS_TR.NONE and session3 == ESYS_TR.NONE:
            if session1 == ESYS_TR.PASSWORD:
                password_auth = self._ctx.password_auth(
                    auth_handle, (session1, session2, session3)
                )
                if password_auth is not None:
                    result = self._ctx.command(
                        TPM2_CC.HierarchyChangeAuth,
                        handles=(auth_handle,),
                        fields=((new_auth_value, "TPM2B_AUTH"),),
                        auth_values=(password_auth,),
                    )
                    if result is not None:
                        self._ctx.set_auth(auth_handle, new_auth)
                        return
            elif self._ctx.hierarchy_change_auth(auth_handle, new_auth_value, session1):
                return

        _unsupported("hierarchy_change_auth")

    @_requires_open
    def dictionary_attack_lock_reset(
        self,
        lock_handle: ESYS_TR = ESYS_TR.LOCKOUT,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_DictionaryAttackLockReset command.

        This function invokes the TPM2_DictionaryAttackLockReset command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            lock_handle (ESYS_TR): ESYS_TR.LOCKOUT. Defaults to ESYS_TR.LOCKOUT.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_DictionaryAttackLockReset

        TPM Command: TPM2_DictionaryAttackLockReset
        """

        _check_handle_type(lock_handle, "lock_handle", expected=(ESYS_TR.LOCKOUT,))
        _check_session_types(session1, session2, session3)
        if self._pure_password_command(
            TPM2_CC.DictionaryAttackLockReset,
            lock_handle,
            (session1, session2, session3),
        ):
            return
        _unsupported("dictionary_attack_lock_reset")

    @_requires_open
    def dictionary_attack_parameters(
        self,
        new_max_tries: int,
        new_recovery_time: int,
        lockout_recovery: int,
        lock_handle: ESYS_TR = ESYS_TR.LOCKOUT,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_DictionaryAttackParameters command.

        This function invokes the TPM2_DictionaryAttackParameters command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            new_max_tries (int): Count of authorization failures before the lockout is imposed.
            new_recovery_time (int): Time in seconds before the authorization failure count
                is automatically decremented.
            lockout_recovery (int): Time in seconds after a lockoutAuth failure before use of lockoutAuth is allowed.
            lock_handle (ESYS_TR): ESYS_TR.LOCKOUT. Defaults to ESYS_TR.LOCKOUT.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_DictionaryAttackParameters

        TPM Command: TPM2_DictionaryAttackParameters
        """

        if not isinstance(new_max_tries, int):
            raise TypeError(
                f"Expected new_max_tries to be an int, got {type(new_max_tries)}"
            )

        if not isinstance(new_recovery_time, int):
            raise TypeError(
                f"Expected new_recovery_time to be an int, got {type(new_recovery_time)}"
            )

        if not isinstance(lockout_recovery, int):
            raise TypeError(
                f"Expected lockout_recovery to be an int, got {type(lockout_recovery)}"
            )

        _check_handle_type(lock_handle, "lock_handle", expected=(ESYS_TR.LOCKOUT,))
        _check_session_types(session1, session2, session3)
        parameters = struct.pack(
            ">III", new_max_tries, new_recovery_time, lockout_recovery
        )
        if self._pure_password_command(
            TPM2_CC.DictionaryAttackParameters,
            lock_handle,
            (session1, session2, session3),
            parameters,
        ):
            return
        _unsupported("dictionary_attack_parameters")

    @_requires_open
    def pp_commands(
        self,
        set_list: TPML_CC,
        clear_list: TPML_CC,
        auth: ESYS_TR = ESYS_TR.PLATFORM,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_PP_Commands command.

        This function invokes the TPM2_PP_Commands command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            set_list (TPML_CC): List of commands to be added to those that will require
                that Physical Presence be asserted.
            clear_list (TPML_CC): clearList List of commands that will no longer require that
                Physical Presence be asserted.
            auth (ESYS_TR): ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.PLATFORM.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_PP_Commands

        TPM Command: TPM2_PP_Commands
        """

        _check_handle_type(auth, "auth", expected=(ESYS_TR.PLATFORM,))
        _check_session_types(session1, session2, session3)
        set_list_value = _get_value(set_list, TPML_CC, "set_list")
        clear_list_value = _get_value(clear_list, TPML_CC, "clear_list")
        password = self._password_auth(
            "pp_commands", auth, (session1, session2, session3)
        )
        result = self._ctx.hierarchy_fields(
            TPM2_CC.PP_Commands,
            auth,
            (
                (set_list_value, "TPML_CC"),
                (clear_list_value, "TPML_CC"),
            ),
            password,
        )
        _require_result(result, "pp_commands")
        return

    @_requires_open
    def set_algorithm_set(
        self,
        algorithm_set: Union[List[int], int],
        auth_handle: ESYS_TR = ESYS_TR.PLATFORM,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_SetAlgorithmSet command.

        This function invokes the TPM2_SetAlgorithmSet command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            algorithm_set (Union[List[int], int]): A TPM vendor-dependent value indicating the
                algorithm set selection.
            auth_handle (ESYS_TR): ESYS_TR.PLATFORM. Defaults to ESYS_TR.PLATFORM.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_SetAlgorithmSet

        TPM Command: TPM2_SetAlgorithmSet
        """

        _check_handle_type(auth_handle, "auth_handle", expected=(ESYS_TR.PLATFORM,))
        _check_session_types(session1, session2, session3)
        if self._pure_password_command(
            TPM2_CC.SetAlgorithmSet,
            auth_handle,
            (session1, session2, session3),
            int(algorithm_set).to_bytes(4, "big"),
        ):
            return
        _unsupported("set_algorithm_set")

    @_requires_open
    def field_upgrade_start(
        self,
        key_handle: ESYS_TR,
        fu_digest: Union[TPM2B_DIGEST, bytes, str],
        manifest_signature: TPMT_SIGNATURE,
        authorization: ESYS_TR = ESYS_TR.PLATFORM,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_FieldUpgradeStart command.

        This function invokes the TPM2_FieldUpgradeStart command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            key_handle (ESYS_TR): Handle of a public area that contains the TPM Vendor
                Authorization Key that will be used to validate manifestSignature.
            fu_digest (Union[TPM2B_DIGEST, bytes, str]): Digest of the first block in the field upgrade sequence.
            manifest_signature (TPMT_SIGNATURE): Signature over fuDigest using the key
                associated with keyHandle (not optional).
            authorization (ESYS_TR): ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.PLATFORM.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_FieldUpgradeStart

        TPM Command: TPM2_FieldUpgradeStart
        """

        _check_handle_type(authorization, "authorization")
        _check_handle_type(key_handle, "key_handle")
        fu_digest_value = _get_value(fu_digest, TPM2B_DIGEST, "fu_digest")
        manifest_signature_value = _get_value(
            manifest_signature, TPMT_SIGNATURE, "manifest_signature"
        )

        _check_session_types(session1, session2, session3)

        password = self._password_auth(
            "field_upgrade_start", authorization, (session1, session2, session3)
        )
        result = self._ctx.field_upgrade_start(
            authorization,
            key_handle,
            fu_digest_value,
            manifest_signature_value,
            password,
        )
        _require_result(result, "field_upgrade_start")
        return

    @_requires_open
    def field_upgrade_data(
        self,
        fu_data: Union[TPM2B_MAX_BUFFER, bytes, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPMT_HA, TPMT_HA]:
        """Invoke the TPM2_FieldUpgradeData command.

        This function invokes the TPM2_FieldUpgradeData command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            fu_data (Union[TPM2B_MAX_BUFFER, bytes, str]): Field upgrade image data.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPMT_HA, TPMT_HA] which is the tagged digest of the next block and the
            tagged digest of the first block of the sequence respectively.

        C Function: Esys_FieldUpgradeData

        TPM Command: TPM2_FieldUpgradeData
        """

        fu_data_value = _get_value(fu_data, TPM2B_MAX_BUFFER, "fu_data")

        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.field_upgrade_data(fu_data_value)
            if result is not None:
                return TPMT_HA(result[0]), TPMT_HA(result[1])

        _unsupported("field_upgrade_data")

    @_requires_open
    def firmware_read(
        self,
        sequence_number: int,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_MAX_BUFFER:
        """Invoke the TPM2_FirmwareRead command.

        This function invokes the TPM2_FirmwareRead command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sequence_number (int):  sequenceNumber The number of previous calls to this command in this sequence.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_MAX_BUFFER which is the field upgrade image data.

        C Function: Esys_FirmwareRead

        TPM Command: TPM2_FirmwareRead
        """

        if not isinstance(sequence_number, int):
            raise TypeError(
                f"Expected sequence_number to be an int, got {type(sequence_number)}"
            )

        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.firmware_read(sequence_number)
            if result is not None:
                return TPM2B_MAX_BUFFER(result[0])

        _unsupported("firmware_read")

    @_requires_open
    def context_save(self, save_handle: ESYS_TR) -> TPMS_CONTEXT:
        """Invoke the TPM2_ContextSave command.

        This function invokes the TPM2_ContextSave command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            save_handle (ESYS_TR): Handle of the resource to save.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPMS_CONTEXT which is the saved save_handle data.

        C Function: Esys_ContextSave

        TPM Command: TPM2_ContextSave
        """

        _check_handle_type(save_handle, "save_handle")
        return TPMS_CONTEXT(self._ctx.context_save(save_handle))

    @_requires_open
    def context_load(self, context: TPMS_CONTEXT) -> ESYS_TR:
        """Invoke the TPM2_ContextLoad command.

        This function invokes the TPM2_ContextLoad command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            context (TPMS_CONTEXT): The context blob.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR which is the handle to the loaded data.

        C Function: Esys_ContextLoad

        TPM Command: TPM2_ContextLoad
        """

        context_value = _get_value(context, TPMS_CONTEXT, "context")
        result = self._ctx.context_load(context_value)
        return ESYS_TR(result, ectx=self)

    @_requires_open
    def flush_context(self, flush_handle: ESYS_TR) -> None:
        """Invoke the TPM2_FlushContext command.

        This function invokes the TPM2_FlushContext command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            flush_handle (ESYS_TR): The handle of the item to flush.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_FlushContext

        TPM Command: TPM2_FlushContext
        """

        _check_handle_type(flush_handle, "flush_handle")
        if self._ctx.flush_context(flush_handle):
            return
        _unsupported("flush_context")

    @_requires_open
    def evict_control(
        self,
        auth: ESYS_TR,
        object_handle: ESYS_TR,
        persistent_handle: int,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Invoke the TPM2_EvictControl command.

        This function invokes the TPM2_EvictControl command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth (ESYS_TR): ESYS_TR.OWNER or ESYS_TR.PLATFORM+{PP}.
            object_handle (ESYS_TR): The handle of a loaded object.
            persistent_handle (int): If objectHandle is a transient object handle, then this is the persistent
                handle for the object.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR handle of ESYS resource for TPM2_HANDLE.

        C Function: Esys_EvictControl

        TPM Command: TPM2_EvictControl
        """

        _check_handle_type(auth, "auth", expected=(ESYS_TR.OWNER, ESYS_TR.PLATFORM))
        _check_handle_type(object_handle, "object_handle")

        _check_session_types(session1, session2, session3)

        password = self._password_auth(
            "evict_control", auth, (session1, session2, session3)
        )
        result = self._ctx.evict_control(
            auth, object_handle, persistent_handle, password
        )
        _require_result(result, "evict_control")
        return ESYS_TR(result, ectx=self)

    @_requires_open
    def read_clock(
        self,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPMS_TIME_INFO:
        """Invoke the TPM2_ReadClock command.

        This function invokes the TPM2_ReadClock command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            The current time as a TPMS_TIME_INFO.

        C Function: Esys_ReadClock

        TPM Command: TPM2_ReadClock
        """
        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            return TPMS_TIME_INFO(self._ctx.read_clock())

        _unsupported("read_clock")

    @_requires_open
    def clock_set(
        self,
        new_time: int,
        auth: ESYS_TR = ESYS_TR.OWNER,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_ClockSet command.

        This function invokes the TPM2_ClockSet command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            new_time (int): New Clock setting in milliseconds.
            auth (ESYS_TR): ESYS_TR.OWNER or ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.OWNER.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_ClockSet

        TPM Command: TPM2_ClockSet
        """

        _check_handle_type(auth, "auth")

        if not isinstance(new_time, int):
            raise TypeError(f"Expected new_time to be an int, got {type(new_time)}")

        _check_session_types(session1, session2, session3)

        if self._pure_password_command(
            TPM2_CC.ClockSet,
            auth,
            (session1, session2, session3),
            struct.pack(">Q", new_time),
        ):
            return
        _unsupported("clock_set")

    @_requires_open
    def clock_rate_adjust(
        self,
        rate_adjust: TPM2_CLOCK,
        auth: ESYS_TR = ESYS_TR.OWNER,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_ClockRateAdjust command.

        This function invokes the TPM2_ClockRateAdjust command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            rate_adjust (TPM2_CLOCK): Adjustment to current Clock update rate.
            auth (ESYS_TR): ESYS_TR.OWNER or ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.OWNER.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_ClockRateAdjust

        TPM Command: TPM2_ClockRateAdjust
        """

        _check_handle_type(auth, "auth", expected=(ESYS_TR.OWNER, ESYS_TR.PLATFORM))

        _check_friendly_int(rate_adjust, "rate_adjustvarname", TPM2_CLOCK)

        _check_session_types(session1, session2, session3)

        if self._pure_password_command(
            TPM2_CC.ClockRateAdjust,
            auth,
            (session1, session2, session3),
            struct.pack(">b", int(rate_adjust)),
        ):
            return
        _unsupported("clock_rate_adjust")

    @_requires_open
    def get_capability(
        self,
        capability: TPM2_CAP,
        prop: int,
        property_count: int = 1,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[bool, TPMS_CAPABILITY_DATA]:
        """Invoke the TPM2_GetCapability command.

        This function invokes the TPM2_GetCapability command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            capability (TPM2_CAP): Group selection; determines the format of the response.
            prop (int): Further definition of information.
            property_count (int): Number of properties of the indicated type to return. Defaults to 1.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[bool, TPMS_CAPABILITY_DATA] which is the Flag to indicate if there are more values of this type
            and the capability data respectively.

        C Function: Esys_GetCapability

        TPM Command: TPM2_GetCapability
        """

        _check_friendly_int(capability, "capability", TPM2_CAP)

        if not isinstance(prop, int):
            raise TypeError(f"Expected prop to be an int, got {type(prop)}")

        if not isinstance(property_count, int):
            raise TypeError(
                f"Expected property_count to be an int, got {type(property_count)}"
            )

        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            more_data, capability_data = self._ctx.get_capability(
                capability, prop, property_count
            )
            return more_data, TPMS_CAPABILITY_DATA(capability_data)
        if (
            session1 not in (ESYS_TR.NONE, ESYS_TR.PASSWORD)
            and session2 == ESYS_TR.NONE
            and session3 == ESYS_TR.NONE
        ):
            more_data, capability_data = self._ctx.get_capability(
                capability, prop, property_count, session1
            )
            return more_data, TPMS_CAPABILITY_DATA(capability_data)

        _unsupported("get_capability")

    @_requires_open
    def ac_get_capability(
        self,
        ac: ESYS_TR,
        capability: TPM_AT,
        count: int,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[bool, TPML_AC_CAPABILITIES]:
        """Invoke the TPM2_AC_GetCapability command.

        This function invokes the TPM2_AC_GetCapability command in a one-call variant.
        This means the function will block until the TPM response is available.

        Args:
            ac (ESYS_TR): Handle indicating the attached component.
            capability (TPM_AT): Group selection; determines the format of the response.
            count (int): Number of properties of the indicated type to return. Defaults to 1.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[bool, TPML_AC_CAPABILITIES] which is the Flag to indicate if there are more values of this type
            and the capability data respectively.

        C Function: Esys_AC_GetCapability

        TPM Command: TPM2_AC_GetCapability
        """
        _check_friendly_int(capability, "capability", TPM_AT)

        if not isinstance(count, int):
            raise TypeError(f"Expected count to be an int, got {type(prop)}")

        _check_handle_type(ac, "ac")
        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            more_data, capability_data = self._ctx.ac_get_capability(
                ac, capability, count
            )
            return more_data, TPML_AC_CAPABILITIES(capability_data)

        _unsupported("ac_get_capability")

    @_requires_open
    def ac_send(
        self,
        ac: ESYS_TR,
        send_object: ESYS_TR,
        nv_auth_handle: ESYS_TR,
        ac_data_in: Union[TPM2B_MAX_BUFFER, bytes, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPMS_AC_OUTPUT:
        """Invoke the TPM2_AC_Send command.

        This function invokes the TPM2_AC_Send command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            ac (ESYS_TR): Handle indicating the attached component.
            send_object (ESYS_TR): Handle of the object being sent to ac
            nv_auth_handle (ESYS_TR): Handle indicating the source of the authorization value
            ac_data_in (Union[TPM2B_MAX_BUFFER, bytes, str]): Optional non sensitive information related to the object
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPMS_AC_OUTPUT result, may include AC specific data or information about an error.

        C Function: Esys_AC_Send

        TPM Command: TPM2_AC_Send
        """

        _check_handle_type(ac, "ac")
        _check_handle_type(send_object, "send_object")
        _check_handle_type(nv_auth_handle, "nv_auth_handle")
        _check_session_types(session1, session2, session3)

        buffer_value = _get_value(ac_data_in, TPM2B_MAX_BUFFER, "ac_data_in")
        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            return TPMS_AC_OUTPUT(
                self._ctx.ac_send(ac, send_object, nv_auth_handle, buffer_value)
            )
        _unsupported("ac_send")

    @_requires_open
    def policy_ac_send_select(
        self,
        object_name: Union[TPM2B_NAME, bytes, str],
        auth_handle_name: Union[TPM2B_NAME, bytes, str],
        ac_name: Union[TPM2B_NAME, bytes, str],
        include_object: TPMI_YES_NO,
        policy_session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_Policy_AC_SendSelect command.

        This function invokes the TPM2_Policy_AC_SendSelect command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            ac (ESYS_TR): Handle indicating the attached component.
            object_name (Union[TPM2B_NAME, bytes, str]): Name of the Object to be sent
            auth_handle_name (Union[TPM2B_NAME, bytes, str]): Name associated with authHandle used in the
                                                              TPM2_AC_Send() command
            auth_handle_name (Union[TPM2B_NAME, bytes, str]): Name of the Attached Component to which the
                                                              Object will be sent
            include_object (TPMI_YES_NO): If SET, objectName will be included in the value in
                                          policySession→policyDigest
            policy_session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPMS_AC_OUTPUT result, may include AC specific data or information about an error.

        C Function: Esys_Policy_AC_SendSelect

        TPM Command: TPM2_Policy_AC_SendSelect
        """

        object_name_value = _get_value(object_name, TPM2B_NAME, "object_name")
        auth_handle_name_value = _get_value(
            auth_handle_name, TPM2B_NAME, "auth_handle_name"
        )
        ac_name_value = _get_value(ac_name, TPM2B_NAME, "ac_name")
        _check_handle_type(policy_session1, "policy_session1")
        _check_handle_type(session2, "session2")
        _check_handle_type(session3, "session3")

        if all(session == ESYS_TR.NONE for session in (session2, session3)):
            self._ctx.policy_ac_send_select(
                policy_session1,
                object_name_value,
                auth_handle_name_value,
                ac_name_value,
                include_object,
            )
            return

        _unsupported("policy_ac_send_select")

    @_requires_open
    def test_parms(
        self,
        parameters: TPMT_PUBLIC_PARMS,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_TestParms command.

        This function invokes the TPM2_TestParms command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            parameters (TPMT_PUBLIC_PARMS): Algorithm parameters to be validated.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_TestParms

        TPM Command: TPM2_TestParms
        """

        parameters_value = _get_value(parameters, TPMT_PUBLIC_PARMS, "parameters")
        _check_session_types(session1, session2, session3)
        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            if self._ctx.test_parms(parameters_value) is not None:
                return
        _unsupported("test_parms")

    @_requires_open
    def nv_define_space(
        self,
        auth: Union[TPM2B_AUTH, bytes, str, None],
        public_info: TPM2B_NV_PUBLIC,
        auth_handle: ESYS_TR = ESYS_TR.OWNER,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> ESYS_TR:
        """Invoke the TPM2_NV_DefineSpace command.

        This function invokes the TPM2_NV_DefineSpace command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth (Union[TPM2B_AUTH, bytes, str, None]): The authorization value.
            public_info (TPM2B_NV_PUBLIC): The public parameters of the NV area.
            auth_handle (ESYS_TR): ESYS_TR.OWNER or ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.OWNER.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            An ESYS_TR handle of ESYS resource for TPM2_HANDLE.

        C Function: Esys_NV_DefineSpace

        TPM Command: TPM2_NV_DefineSpace
        """

        _check_handle_type(
            auth_handle, "auth_handle", expected=(ESYS_TR.OWNER, ESYS_TR.PLATFORM)
        )
        _check_session_types(session1, session2, session3)
        auth_value = _get_value(auth, TPM2B_AUTH, "auth", allow_none=True)
        public_info_value = _get_value(public_info, TPM2B_NV_PUBLIC, "public_info")
        password_auth = self._password_auth(
            "nv_define_space", auth_handle, (session1, session2, session3)
        )
        if auth_value is None:
            auth_value = TPM2B_AUTH()
        resource = self._ctx.nv_define_space(
            auth_handle,
            auth_value,
            public_info_value,
            password_auth,
        )
        _require_result(resource, "nv_define_space")
        return ESYS_TR(resource.esys_handle, ectx=self)

    @_requires_open
    def nv_undefine_space(
        self,
        nv_index: ESYS_TR,
        auth_handle: ESYS_TR = ESYS_TR.OWNER,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_UndefineSpace command.

        This function invokes the TPM2_NV_UndefineSpace command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): he NV Index to remove from NV space.
            auth_handle (ESYS_TR): ESYS_TR.OWNER or ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.OWNER.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_UndefineSpace

        TPM Command: TPM2_NV_UndefineSpace
        """

        _check_handle_type(auth_handle, "auth_handle")
        _check_handle_type(nv_index, "nv_index")
        _check_session_types(session1, session2, session3)
        password_auth = self._password_auth(
            "nv_undefine_space", auth_handle, (session1, session2, session3)
        )
        if self._ctx.nv_undefine_space(auth_handle, nv_index, password_auth):
            return
        _unsupported("nv_undefine_space")

    @_requires_open
    def nv_undefine_space_special(
        self,
        nv_index: ESYS_TR,
        session1: ESYS_TR,
        platform: ESYS_TR = ESYS_TR.PLATFORM,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_UndefineSpaceSpecial command.

        This function invokes the TPM2_NV_UndefineSpaceSpecial command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): Index to be deleted.
            session1 (ESYS_TR): Session handle for authorization of nvIndex (required).
            platform (ESYS_TR): platform ESYS_TR.PLATFORM+{PP}. Defaults to ESYS_TR.PLATFORM.
            session2 (ESYS_TR): Session handle for authorization of platform (optional). Defaults to ESYS_TR.PASSWORD.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_UndefineSpaceSpecial

        TPM Command: TPM2_NV_UndefineSpaceSpecial
        """

        _check_handle_type(nv_index, "nv_index")
        _check_handle_type(platform, "platform", expected=(ESYS_TR.PLATFORM,))
        _check_session_types(session1, session2, session3)
        platform_resource = self._ctx.resources.get(int(platform))
        if (
            platform_resource is not None
            and session1 not in (ESYS_TR.NONE, ESYS_TR.PASSWORD)
            and session2 == ESYS_TR.PASSWORD
            and session3 == ESYS_TR.NONE
            and self._ctx.nv_undefine_space_special(
                nv_index, platform, session1, platform_resource.auth
            )
        ):
            return
        _unsupported("nv_undefine_space_special")

    @_requires_open
    def nv_read_public(
        self,
        nv_index: ESYS_TR,
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_NV_PUBLIC, TPM2B_NAME]:
        """Invoke the TPM2_NV_ReadPublic command.

        This function invokes the TPM2_NV_ReadPublic command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_NV_PUBLIC, TPM2B_NAME] which is the public area of the NV Index and the
            name of the NV Index respectively.

        C Function: Esys_NV_ReadPublic

        TPM Command: TPM2_NV_ReadPublic
        """

        _check_handle_type(nv_index, "nv_index")
        _check_session_types(session1, session2, session3)
        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.nv_read_public(nv_index)
            if result is not None:
                nv_public, nv_name = result
                return (
                    TPM2B_NV_PUBLIC(nv_public),
                    TPM2B_NAME(nv_name),
                )
        _unsupported("nv_read_public")

    @_requires_open
    def nv_write(
        self,
        nv_index: ESYS_TR,
        data: Union[TPM2B_MAX_NV_BUFFER, bytes, str],
        offset: int = 0,
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_Write command.

        This function invokes the TPM2_NV_Write command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index of the area to write.
            data (Union[TPM2B_MAX_NV_BUFFER, bytes, str]): The data to write.
            offset (int): The offset into the NV Area. Defaults to 0.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization. Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_Write

        TPM Command: TPM2_NV_Write
        """

        if auth_handle is None:
            auth_handle = nv_index
        _check_handle_type(nv_index, "nv_index")
        _check_handle_type(auth_handle, "auth_handle")
        _check_session_types(session1, session2, session3)
        data_value = _get_value(data, TPM2B_MAX_NV_BUFFER, "data")
        password_auth = self._password_auth(
            "nv_write", auth_handle, (session1, session2, session3)
        )
        if self._ctx.nv_write(auth_handle, nv_index, data_value, offset, password_auth):
            return
        _unsupported("nv_write")

    @_requires_open
    def nv_increment(
        self,
        nv_index: ESYS_TR,
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_Increment command.

        This function invokes the TPM2_NV_Increment command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index to increment.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization. Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_Increment

        TPM Command: TPM2_NV_Increment
        """

        if auth_handle is None:
            auth_handle = nv_index
        _check_handle_type(auth_handle, "auth_handle")
        _check_handle_type(nv_index, "nv_index")
        _check_session_types(session1, session2, session3)
        password_auth = self._password_auth(
            "nv_increment", auth_handle, (session1, session2, session3)
        )
        if self._ctx.nv_increment(auth_handle, nv_index, password_auth):
            return
        _unsupported("nv_increment")

    @_requires_open
    def nv_extend(
        self,
        nv_index: ESYS_TR,
        data: Union[TPM2B_MAX_NV_BUFFER, bytes, str],
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_Extend command.

        This function invokes the TPM2_NV_Extend command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index to extend.
            data (Union[TPM2B_MAX_NV_BUFFER, bytes, str]): The data to extend.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization. Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_Extend

        TPM Command: TPM2_NV_Extend
        """

        if auth_handle is None:
            auth_handle = nv_index
        _check_handle_type(auth_handle, "auth_handle")
        _check_handle_type(nv_index, "nv_index")
        _check_session_types(session1, session2, session3)
        data_value = _get_value(data, TPM2B_MAX_NV_BUFFER, "data")
        password_auth = self._password_auth(
            "nv_extend", auth_handle, (session1, session2, session3)
        )
        if self._ctx.nv_extend(auth_handle, nv_index, data_value, password_auth):
            return
        _unsupported("nv_extend")

    @_requires_open
    def nv_set_bits(
        self,
        nv_index: ESYS_TR,
        bits: int,
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_SetBits command.

        This function invokes the TPM2_NV_SetBits command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index to extend.
            bits (int): The data to OR with the current contents.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization. Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_SetBits

        TPM Command: TPM2_NV_SetBits
        """

        if auth_handle is None:
            auth_handle = nv_index

        _check_handle_type(auth_handle, "auth_handle")

        if not isinstance(bits, int):
            raise TypeError(f"Expected bits to be an int, got {type(bits)}")

        _check_handle_type(nv_index, "nv_index")
        _check_session_types(session1, session2, session3)
        password_auth = self._password_auth(
            "nv_set_bits", auth_handle, (session1, session2, session3)
        )
        if self._ctx.nv_set_bits(auth_handle, nv_index, bits, password_auth):
            return
        _unsupported("nv_set_bits")

    @_requires_open
    def nv_write_lock(
        self,
        nv_index: ESYS_TR,
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_WriteLock command.

        This function invokes the TPM2_NV_WriteLock command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index to extend.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization. Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_WriteLock

        TPM Command: TPM2_NV_WriteLock
        """

        if auth_handle is None:
            auth_handle = nv_index
        _check_handle_type(auth_handle, "auth_handle")
        _check_handle_type(nv_index, "nv_index")
        _check_session_types(session1, session2, session3)
        password_auth = self._password_auth(
            "nv_write_lock", auth_handle, (session1, session2, session3)
        )
        if self._ctx.nv_write_lock(auth_handle, nv_index, password_auth):
            return
        _unsupported("nv_write_lock")

    @_requires_open
    def nv_global_write_lock(
        self,
        auth_handle: ESYS_TR = ESYS_TR.OWNER,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_GlobalWriteLock command.

        This function invokes the TPM2_NV_GlobalWriteLock command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            auth_handle (ESYS_TR): Handle indicating the source of the authorization. Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_GlobalWriteLock

        TPM Command: TPM2_NV_GlobalWriteLock
        """

        _check_handle_type(auth_handle, "auth_handle")
        _check_session_types(session1, session2, session3)
        password_auth = self._password_auth(
            "nv_global_write_lock", auth_handle, (session1, session2, session3)
        )
        if self._ctx.nv_global_write_lock(auth_handle, password_auth):
            return
        _unsupported("nv_global_write_lock")

    @_requires_open
    def nv_read(
        self,
        nv_index: ESYS_TR,
        size: int,
        offset: int = 0,
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_MAX_NV_BUFFER:
        """Invoke the TPM2_NV_Read command.

        This function invokes the TPM2_NV_Read command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index to be read.
            size (int): Number of octets to read.
            offset (int): Octet offset into the area (optional). Defaults to 0.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization. Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_MAX_NV_BUFFER which is the data read.

        C Function: Esys_NV_Read

        TPM Command: TPM2_NV_Read
        """

        if auth_handle is None:
            auth_handle = nv_index
        _check_handle_type(nv_index, "nv_index")

        if not isinstance(size, int):
            raise TypeError(f"Expected size to be an int, got {type(size)}")

        if not isinstance(offset, int):
            raise TypeError(f"Expected offset to be an int, got {type(offset)}")

        _check_handle_type(auth_handle, "auth_handle")
        _check_session_types(session1, session2, session3)

        password_auth = self._password_auth(
            "nv_read", auth_handle, (session1, session2, session3)
        )
        python_data = self._ctx.nv_read(
            auth_handle, nv_index, size, offset, password_auth
        )
        _require_result(python_data, "nv_read")
        return TPM2B_MAX_NV_BUFFER(python_data)

    @_requires_open
    def nv_read_lock(
        self,
        nv_index: ESYS_TR,
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_ReadLock command.

        This function invokes the TPM2_NV_ReadLock command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): The NV Index to be locked.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization (optional). Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_ReadLock

        TPM Command: TPM2_NV_ReadLock
        """

        if auth_handle is None:
            auth_handle = nv_index
        _check_handle_type(nv_index, "nv_index")
        _check_handle_type(auth_handle, "auth_handle")
        _check_session_types(session1, session2, session3)
        password_auth = self._password_auth(
            "nv_read_lock", auth_handle, (session1, session2, session3)
        )
        if self._ctx.nv_read_lock(auth_handle, nv_index, password_auth):
            return
        _unsupported("nv_read_lock")

    @_requires_open
    def nv_change_auth(
        self,
        nv_index: ESYS_TR,
        new_auth: Union[TPM2B_DIGEST, bytes, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> None:
        """Invoke the TPM2_NV_ChangeAuth command.

        This function invokes the TPM2_NV_ChangeAuth command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            nv_index (ESYS_TR): Handle of the entity.
            new_auth (Union[TPM2B_DIGEST, bytes, str]): New authorization value.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_NV_ChangeAuth

        TPM Command: TPM2_NV_ChangeAuth
        """

        _check_handle_type(nv_index, "nv_index")
        _check_session_types(session1, session2, session3)
        new_auth_value = _get_value(new_auth, TPM2B_DIGEST, "new_auth")
        password_auth = self._ctx.password_auth(
            nv_index, (session1, session2, session3)
        )
        if password_auth is not None and self._ctx.nv_change_auth(
            nv_index, new_auth_value, password_auth
        ):
            return
        if (
            session1 not in (ESYS_TR.NONE, ESYS_TR.PASSWORD)
            and session2 == ESYS_TR.NONE
            and session3 == ESYS_TR.NONE
            and self._ctx.nv_change_auth_session(nv_index, new_auth_value, session1)
        ):
            return
        _unsupported("nv_change_auth")

    @_requires_open
    def nv_certify(
        self,
        sign_handle: ESYS_TR,
        nv_index: ESYS_TR,
        qualifying_data: Union[TPM2B_DATA, bytes, str],
        in_scheme: TPMT_SIG_SCHEME,
        size: int,
        offset: int = 0,
        auth_handle: Optional[ESYS_TR] = None,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.PASSWORD,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> Tuple[TPM2B_ATTEST, TPMT_SIGNATURE]:
        """Invoke the TPM2_NV_Certify command.

        This function invokes the TPM2_NV_Certify command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            sign_handle (ESYS_TR): Handle of the key used to sign the attestation structure.
            nv_index (ESYS_TR): Index for the area to be certified.
            qualifying_data (Union[TPM2B_DATA, bytes, str]): User-provided qualifying data.
            in_scheme (TPMT_SIG_SCHEME): TPM2_Signing scheme to use if the scheme for signHandle is
                TPM2_ALG.NULL.
            size (int): Number of octets to certify.
            offset (int): Octet offset into the area (optional). Defaults to 0.
            auth_handle (ESYS_TR): Handle indicating the source of the authorization (optional). Defaults to the nv_index.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A Tuple[TPM2B_ATTEST, TPMT_SIGNATURE] which is the structure that was signed and the
            signature over that structure respectively.

        C Function: Esys_NV_Certify

        TPM Command: TPM2_NV_Certify
        """

        if auth_handle is None:
            auth_handle = nv_index
        _check_handle_type(sign_handle, "sign_handle")
        _check_handle_type(auth_handle, "auth_handle")
        _check_handle_type(nv_index, "nv_index")
        _check_session_types(session1, session2, session3)
        qualifying_data_value = _get_value(
            qualifying_data, TPM2B_DATA, "qualifying_data"
        )
        in_scheme_value = _get_value(in_scheme, TPMT_SIG_SCHEME, "in_scheme")

        if not isinstance(size, int):
            raise TypeError(f"Expected size to be of type int, got: {type(size)}")

        if not isinstance(offset, int):
            raise TypeError(f"Expected offset to be of type int, got: {type(offset)}")

        auths = self._password_auths(
            "nv_certify", (sign_handle, auth_handle), (session1, session2, session3)
        )
        result = self._ctx.nv_certify(
            sign_handle,
            auth_handle,
            nv_index,
            qualifying_data_value,
            in_scheme_value,
            size,
            offset,
            auths,
        )
        _require_result(result, "nv_certify")
        return (
            TPM2B_ATTEST(result[0]),
            TPMT_SIGNATURE(result[1]),
        )

    @_requires_open
    def act_set_timeout(
        self,
        act_handle: ESYS_TR,
        start_timeout: int,
        session1: ESYS_TR = ESYS_TR.PASSWORD,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ):
        """Invoke the TPM2_ACT_SetTimeout command.

        This function invokes the TPM2_ACT_SetTimeout command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            act_handle (ESYS_TR): ACT handle to set the timeout on.
            start_timeout (int): The start timeout value for the ACT in seconds.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.PASSWORD.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        C Function: Esys_ACT_SetTimeout

        TPM Command: TPM2_ACT_SetTimeout
        """
        _check_handle_type(act_handle, "act_handle")
        _check_session_types(session1, session2, session3)

        if (session1, session2, session3) == (
            ESYS_TR.PASSWORD,
            ESYS_TR.NONE,
            ESYS_TR.NONE,
        ):
            self._ctx.act_set_timeout(act_handle, start_timeout)
            return

        _unsupported("act_set_timeout")

    @_requires_open
    def vendor_tcg_test(
        self,
        input_data: Union[TPM2B_DATA, bytes, str],
        session1: ESYS_TR = ESYS_TR.NONE,
        session2: ESYS_TR = ESYS_TR.NONE,
        session3: ESYS_TR = ESYS_TR.NONE,
    ) -> TPM2B_DATA:
        """Invoke the TPM2_Vendor_TCG_Test command.

        This function invokes the TPM2_Vendor_TCG_Test command in a one-call
        variant. This means the function will block until the TPM response is
        available.

        Args:
            input_data (Union[TPM2B_DATA, bytes, str]): Dummy data.
            session1 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session2 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.
            session3 (ESYS_TR): A session for securing the TPM command (optional). Defaults to ESYS_TR.NONE.

        Raises:
            TypeError: If a parameter is not of an expected type.
            ValueError: If a parameter is not of an expected value.
            TSS2_Exception: Any of the various TSS2_RC's the lower layers can return.

        Returns:
            A TPM2B_DATA which is the output dummy data.

        C Function: Esys_Vendor_TCG_Test

        TPM Command: TPM2_Vendor_TCG_Test
        """

        input_data_value = _get_value(input_data, TPM2B_DATA, "input_data")

        _check_session_types(session1, session2, session3)

        if all(session == ESYS_TR.NONE for session in (session1, session2, session3)):
            result = self._ctx.vendor_tcg_test(input_data_value)
            if result is not None:
                return TPM2B_DATA(result[0])

        _unsupported("vendor_tcg_test")

    @_requires_open
    def load_blob(
        self, data: bytes, type_: int = _DEFAULT_LOAD_BLOB_SELECTOR
    ) -> ESYS_TR:
        """load binary ESAPI object as binary blob. Supported are the types :const:`constants.FAPI_ESYSBLOB.CONTEXTLOAD` and :const:`constants.FAPI_ESYSBLOB.DESERIALIZE`.

        Args:
            data (bytes): Binary blob of the ESAPI object to load.
            type_ (int): :const:`constants.FAPI_ESYSBLOB.CONTEXTLOAD` or :const:`constants.FAPI_ESYSBLOB.DESERIALIZE`. Defaults to :const:`constants.FAPI_ESYSBLOB.CONTEXTLOAD`
              if FAPI is installed else :const:`constants.FAPI_ESYSBLOB.DESERIALIZE`.

        Raises:
            ValueError: If type\\_ is not of an expected value.

        Returns:
            ESYS_TR: The ESAPI handle to the loaded object.
        """
        if type_ == FAPI_ESYSBLOB.CONTEXTLOAD:
            context, consumed = TPMS_CONTEXT.unmarshal(data)
            if consumed != len(data):
                raise ValueError("TPMS_CONTEXT blob has trailing data")
            return self.context_load(context)
        if type_ == FAPI_ESYSBLOB.DESERIALIZE:
            return self.tr_deserialize(data)
        raise ValueError(
            f"Expected type_ to be FAPI_ESYSBLOB.CONTEXTLOAD or FAPI_ESYSBLOB.DESERIALIZE, got {type_}"
        )

    @_requires_open
    def tr_serialize(self, esys_handle: ESYS_TR) -> bytes:
        """Serialization of an ESYS_TR into a byte buffer.

        Serialize the metadata of an ESYS_TR object into a byte buffer such that it
        can be stored on disk for later use by a different program or context.
        The serialized object can be deserialized using tr_deserialize.

        Args:
            esys_handle (ESYS_TR): The ESYS_TR object to serialize.

        Returns:
            The serialized object as bytes.

        C Function: Esys_TR_Serialize

        Raises:
            TypeError: If esys_handle is not an ESYS_TR.
            TSS2_Exception:
              - TSS2_ESYS_RC_BAD_TR if the ESYS_TR object is unknown to the
                ESYS_CONTEXT.

              - TSS2_ESYS_RC_MEMORY if the buffer for marshaling the object can't
                be allocated.

              - TSS2_ESYS_RC_BAD_VALUE For invalid ESYS data to be marshaled.

              - TSS2_RCs produced by lower layers of the software stack.
        """
        _check_handle_type(esys_handle, "esys_handle")

        return self._ctx.serialize_resource(esys_handle)

    @_requires_open
    def tr_deserialize(self, buffer: bytes) -> ESYS_TR:
        """Deserialization of an ESYS_TR from a byte buffer.

        Deserialize the metadata of an ESYS_TR object from a byte buffer that was
        stored on disk for later use by a different program or context.
        An object can be serialized using tr_serialize.

        Args:
            buffer (bytes): The ESYS_TR object to deserialize.

        Returns:
            ESYS_TR: The ESAPI handle to the deserialized object.

        C Function: Esys_TR_Deserialize

        Raises:
            TypeError: If a parameter is the incorrect type.

            TSS2_Exception:

               - TSS2_ESYS_RC_MEMORY if the object can not be allocated.

               - TSS2_RCs produced by lower layers of the software stack.
        """

        if not isinstance(buffer, bytes):
            raise TypeError(f"Expected buffer to be of type bytes, got: {type(buffer)}")

        result = self._ctx.deserialize_resource(buffer)
        return ESYS_TR(result, ectx=self)

    @staticmethod
    def _fixup_hierarchy(hierarchy: ESYS_TR) -> Union[TPM2_RH, ESYS_TR]:
        """Return the hierarchy handle used by the Python ESAPI.

        Args:
            hierarchy (ESYS_TR): The ESYS_TR object to map tp TPM2_RH constant.

        Returns:
          The hierarchy handle.
        """
        return hierarchy
