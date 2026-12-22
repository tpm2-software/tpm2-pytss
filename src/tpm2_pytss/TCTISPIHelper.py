# SPDX-License-Identifier: BSD-2

"""Python SPI-helper TCTI."""

from .TCTI import TCTI


class TCTISPIHelper(TCTI):
    """Base class for TPM SPI transports implemented with Python callbacks."""

    def __init__(self, with_wait_state=False):
        self._with_wait_state = with_wait_state
        required = [
            "on_spi_transfer",
            "on_timeout_expired",
            "on_start_timeout",
            "on_sleep_ms",
        ]
        if with_wait_state:
            required.extend(("on_spi_acquire", "on_spi_release"))
        missing = [
            name
            for name in required
            if getattr(type(self), name) is getattr(TCTISPIHelper, name)
        ]
        if missing:
            raise NotImplementedError(f"Subclasses must implement {','.join(missing)}")

        self.on_sleep_ms(1)
        self.on_start_timeout(1)
        self.on_timeout_expired()
        if with_wait_state:
            self.on_spi_acquire()
        for _ in range(8 if with_wait_state else 4):
            self.on_spi_transfer(b"\x00" * 4)
        if with_wait_state:
            self.on_spi_release()
        super().__init__()

    @property
    def waitstate(self):
        return self._with_wait_state

    def on_sleep_ms(self, milliseconds: int) -> None:
        pass

    def on_start_timeout(self, milliseconds: int) -> None:
        pass

    def on_timeout_expired(self) -> bool:
        pass

    def on_spi_transfer(self, data_in: bytes) -> bytes:
        pass

    def on_finalize(self) -> None:
        pass

    def on_spi_acquire(self) -> None:
        pass

    def on_spi_release(self) -> None:
        pass
