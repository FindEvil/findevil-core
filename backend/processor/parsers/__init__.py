"""Parser subpackages for forensics artifacts.

Import concrete parsers from their modules, e.g.
``from processor.parsers.evtx.evtx import EVTXParser``.

This package intentionally does **not** import every parser at load time, so Celery
can ``importlib.import_module`` a single parser without pulling optional
dependencies required by other parsers.
"""

__all__: list[str] = []
