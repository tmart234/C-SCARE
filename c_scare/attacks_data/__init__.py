# SPDX-License-Identifier: GPL-2.0-only
"""
Lazy data-file loader for FuzzerRegressionAttacks payloads.

The AFL++-distilled regression artifacts (base64+zlib blobs and the
verified-20260728 manifest) used to live inline as ~500 lines of string
literals inside ``c_scare.attacks``. They now live as data files in this
package and are loaded on demand, so importing ``c_scare.attacks`` does not
pay for (or carry around) the blob text.

Loaders are intentionally thin and cached:

    from c_scare import attacks_data

    payload = attacks_data.load_b64z_payload('dcmtk_path_afl_crash')
    manifest = attacks_data.load_json_manifest('verified_20260728_afl_manifest')
"""

import base64
import json
import zlib
from functools import lru_cache
from importlib import resources

__all__ = ['load_b64z_payload', 'load_json_manifest']

_PKG = 'c_scare.attacks_data'


@lru_cache(maxsize=None)
def load_b64z_payload(name: str) -> bytes:
    """Load and decode a base64+zlib payload from the attacks_data package.

    ``name`` is the data-file stem (without extension), e.g.
    ``'dcmtk_path_afl_crash'`` for ``dcmtk_path_afl_crash.b64z``.
    """
    ref = resources.files(_PKG).joinpath(f'{name}.b64z')
    return zlib.decompress(base64.b64decode(ref.read_text(encoding='ascii')))


@lru_cache(maxsize=None)
def load_json_manifest(name: str) -> list:
    """Load a JSON manifest (list of dicts) from the attacks_data package.

    ``name`` is the data-file stem (without extension), e.g.
    ``'verified_20260728_afl_manifest'``.
    """
    ref = resources.files(_PKG).joinpath(f'{name}.json')
    return json.loads(ref.read_text(encoding='utf-8'))
