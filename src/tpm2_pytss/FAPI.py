# SPDX-License-Identifier: BSD-2

"""TPM Feature API implemented directly in Python."""

import contextlib
import json
import os
import tempfile
from typing import Optional

from .fapi_info import FapiInfo
from .internal.fapi import _FAPI
from .TCTI import TCTI

FAPI_CONFIG_ENV = "TSS2_FAPICONF"
FAPI_CONFIG_PATHS = [
    "/etc/tpm2-tss/fapi-config.json",
    "/usr/local/etc/tpm2-tss/fapi-config.json",
]


class FAPIConfig(contextlib.ExitStack):
    """Temporarily install a FAPI configuration for the current process."""

    def __init__(self, config: Optional[dict] = None, temp_dirs: bool = True, **kwargs):
        super().__init__()
        self.config_env_backup = None
        self.config_tmp_path = None
        self.config = config

        if not (config is not None or temp_dirs or kwargs):
            return

        if self.config is None:
            config_path = os.environ.get(FAPI_CONFIG_ENV)
            if config_path is not None:
                with open(config_path, encoding="utf-8") as config_file:
                    self.config = json.load(config_file)
            else:
                for path in FAPI_CONFIG_PATHS:
                    try:
                        with open(path, encoding="utf-8") as config_file:
                            self.config = json.load(config_file)
                        break
                    except FileNotFoundError:
                        continue
            if self.config is None:
                raise RuntimeError(
                    f"Could not find fapi config at {FAPI_CONFIG_PATHS}, "
                    f"set env var {FAPI_CONFIG_ENV}"
                )

        self.config = {**self.config, **kwargs}
        if temp_dirs:
            temporary = {
                "user_dir": self.enter_context(tempfile.TemporaryDirectory()),
                "system_dir": self.enter_context(tempfile.TemporaryDirectory()),
                "log_dir": self.enter_context(tempfile.TemporaryDirectory()),
            }
            conflicts = [name for name in temporary if name in kwargs]
            if conflicts:
                raise ValueError(
                    "Conflicting config entries from temp_dirs and **kwargs: "
                    f"{conflicts}"
                )
            self.config = {**self.config, **temporary}

        with tempfile.NamedTemporaryFile(
            mode="w", delete=False, encoding="utf-8"
        ) as config_file:
            self.config_tmp_path = config_file.name
            json.dump(self.config, config_file)

        self.config_env_backup = os.environ.get(FAPI_CONFIG_ENV)
        os.environ[FAPI_CONFIG_ENV] = self.config_tmp_path

    def __exit__(self, exc_type, exc_val, exc_tb):
        super().__exit__(exc_type, exc_val, exc_tb)
        if self.config_env_backup is None:
            os.environ.pop(FAPI_CONFIG_ENV, None)
        else:
            os.environ[FAPI_CONFIG_ENV] = self.config_env_backup
        if self.config_tmp_path is not None:
            os.unlink(self.config_tmp_path)


class FAPI(_FAPI):
    """The TPM2 Feature API."""

    encoding = "utf-8"

    def __enter__(self):
        return self

    def __exit__(self, _type, value, traceback):
        self.close()

    @property
    def version(self):
        return FapiInfo(json.loads(self.get_info())).version

    @property
    def config(self):
        return FapiInfo(json.loads(self.get_info())).fapi_config

    @property
    def tcti(self):
        self._connect()
        if self.transport is None:
            raise NotImplementedError("FAPI configuration has no supported TCTI")
        return TCTI(transport=self.transport)
