# SPDX-License-Identifier: Apache-2.0
import deputize


def test_paket_hat_version_und_profil():
    assert deputize.__version__ == "0.1.0"
    assert deputize.PROFILE_VCT == "urn:agent-mandate:1"
