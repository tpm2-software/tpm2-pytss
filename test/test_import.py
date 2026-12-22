#!/usr/bin/python3 -u
# SPDX-License-Identifier: BSD-2

import unittest


class ImportTest(unittest.TestCase):
    def test_public_api_imports(self):
        import tpm2_pytss

        self.assertIsNotNone(tpm2_pytss.ESAPI)
        self.assertIsNotNone(tpm2_pytss.FAPI)
        self.assertIsNotNone(tpm2_pytss.TCTI)
        self.assertIsNotNone(tpm2_pytss.TPM2B_PUBLIC)
        self.assertIsNotNone(tpm2_pytss.TPM2_ALG)
