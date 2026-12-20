# SPDX-License-Identifier: GPL-2.0-only
from .cve_dimse import _CVEAttacksDimse
from .cve_polyglot import _CVEAttacksPolyglot
from .cve_gdcm import _CVEAttacksGdcm
from .cve_pixel import _CVEAttacksPixel
from .cve_query import _CVEAttacksQuery
from .cve_nesting import _CVEAttacksNesting

class CVEAttacks(_CVEAttacksDimse, _CVEAttacksPolyglot, _CVEAttacksGdcm,
                  _CVEAttacksPixel, _CVEAttacksQuery, _CVEAttacksNesting):
    """
    CVE-specific test cases organized by CVE number.

    Each method generates one or more AttackResult objects that reproduce
    the conditions described in the CVE.
    """
    pass


# Mixin methods reference the final CVEAttacks class by global name at call
# time (as they did in the old monolith). Publish it into each mixin
# module's globals now that the class exists; a top-level import there
# would be circular.
from . import cve_dimse as _cve_dimse
from . import cve_polyglot as _cve_polyglot
from . import cve_gdcm as _cve_gdcm
from . import cve_pixel as _cve_pixel
from . import cve_query as _cve_query
from . import cve_nesting as _cve_nesting

for _mixin_module in (_cve_dimse, _cve_polyglot, _cve_gdcm,
                      _cve_pixel, _cve_query, _cve_nesting):
    _mixin_module.CVEAttacks = CVEAttacks
del _mixin_module, _cve_dimse, _cve_polyglot, _cve_gdcm, _cve_pixel, _cve_query, _cve_nesting
