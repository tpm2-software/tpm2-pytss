from typing import Union


class TSS2_Exception(RuntimeError):
    """TSS2_Exception represents an error returned by the TSS APIs."""

    # prevent cirular dependency and don't use the types directly here.
    def __init__(self, rc: Union["TSS2_RC", "TPM2_RC", int]):
        if isinstance(rc, int):
            # defer this to avoid circular dep.
            from .constants import TSS2_RC

            rc = TSS2_RC(rc)
        from .constants import TPM2_RC
        from .internal.rcdecode import decode_rc

        errmsg = decode_rc(rc)
        super().__init__(errmsg)

        self._rc = rc
        self._handle = 0
        self._parameter = 0
        self._session = 0
        self._error = 0
        if self._rc & TPM2_RC.FMT1:
            self._parse_fmt1()
        else:
            self._error = self._rc

    def _parse_fmt1(self):
        from .constants import TPM2_RC

        self._error = int(TPM2_RC.FMT1 + (self.rc & (TPM2_RC.P - 1)))

        if self.rc & TPM2_RC.P:
            self._parameter = int((self.rc & TPM2_RC.N_MASK) // TPM2_RC.RC1)
        elif self.rc & TPM2_RC.S:
            self._session = int(((self.rc - TPM2_RC.S) & TPM2_RC.N_MASK) // TPM2_RC.RC1)
        else:
            self._handle = int((self.rc & TPM2_RC.N_MASK) // TPM2_RC.RC1)

    @property
    def rc(self):
        """int: The return code from the API call."""
        return self._rc

    @property
    def handle(self):
        """int: The handle related to the error, 0 if not related to any handle."""
        return self._handle

    @property
    def parameter(self):
        """int: The parameter related to the error, 0 if not related to any parameter."""
        return self._parameter

    @property
    def session(self):
        """int: The session related to the error, 0 if not related to any session."""
        return self._session

    @property
    def error(self):
        """int: The error with handle, parameter and session stripped."""
        return self._error

    @property
    def fmt1(self):
        """bool: True if the error is related to a handle, parameter or session."""
        from .constants import TPM2_RC

        return bool(self._rc & TPM2_RC.FMT1)
