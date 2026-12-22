"""Single source of truth for Celery parser name → module/class lookup."""

from __future__ import annotations

PARSER_MODULE_PATHS: dict[str, str] = {
    "mft": "processor.parsers.mft.mft2es",
    "mft2es": "processor.parsers.mft.mft2es",
    "evtx": "processor.parsers.evtx.evtx",
    "usn": "processor.parsers.usnjrnl.usn",
    "registry": "processor.parsers.registry.registry",
    "mplog": "processor.parsers.defender.mplog.mplog",
    "console_history": "processor.parsers.PowerShell.ConsoleHistory.console_history",
    "prefetch2es": "processor.parsers.prefetch.prefetch2es",
    "ual2es": "processor.parsers.UAL.ual2es",
    "shellbags2es": "processor.parsers.shellitems.shellbags.shellbags2es",
    "lnk2es": "processor.parsers.shellitems.lnk_files.lnk2es",
    "jumplist2es": "processor.parsers.shellitems.jump_lists.jumplist2es",
    "logfile": "processor.parsers.logfile.logfile2es",
    "logfile2es": "processor.parsers.logfile.logfile2es",
    "browser_activity": "processor.parsers.browser_activity.browser_activity2es",
    "browser_activity2es": "processor.parsers.browser_activity.browser_activity2es",
    "activities_cache": "processor.parsers.activities_cache.activities_cache2es",
    "activities_cache2es": "processor.parsers.activities_cache.activities_cache2es",
    "srum": "processor.parsers.srum.srum2es",
    "srum2es": "processor.parsers.srum.srum2es",
    "memory2es": "processor.parsers.memory.memory2es",
    "mpenginedb": "processor.parsers.defender.mpenginedb.mpenginedb2es",
    "mpenginedb2es": "processor.parsers.defender.mpenginedb.mpenginedb2es",
    "iis": "processor.parsers.iis.iis2es",
    "iis2es": "processor.parsers.iis.iis2es",
}

PARSER_CLASSES: dict[str, str] = {
    "mft": "MFTParser",
    "mft2es": "MFTParser",
    "evtx": "EVTXParser",
    "usn": "USNParser",
    "registry": "RegistryParser",
    "mplog": "MPLogParser",
    "console_history": "ConsoleHistoryParser",
    "prefetch2es": "PrefetchParser",
    "ual2es": "UALParser",
    "shellbags2es": "ShellBagsParser",
    "lnk2es": "LnkParser",
    "jumplist2es": "JumpListParser",
    "logfile": "LogFileParser",
    "logfile2es": "LogFileParser",
    "browser_activity": "BrowserActivityParser",
    "browser_activity2es": "BrowserActivityParser",
    "activities_cache": "ActivitiesCacheParser",
    "activities_cache2es": "ActivitiesCacheParser",
    "srum": "SRUMParser",
    "srum2es": "SRUMParser",
    "memory2es": "MemoryParser",
    "mpenginedb": "MpEngineDbParser",
    "mpenginedb2es": "MpEngineDbParser",
    "iis": "IisParser",
    "iis2es": "IisParser",
}


def known_parser_names() -> frozenset[str]:
    """Parser names the parse worker will import."""
    return frozenset(PARSER_MODULE_PATHS)


def resolve_parser(parser_name: str) -> tuple[str, str]:
    """Return ``(module_path, class_name)`` for a scanner YAML parser key.

    Raises:
        ValueError: If the parser is not registered. Message matches the
            worker error shown in Parse details: ``Unknown parser: …``.
    """
    if parser_name.endswith(".py"):
        parser_name = parser_name[:-3]
    module_path = PARSER_MODULE_PATHS.get(parser_name)
    class_name = PARSER_CLASSES.get(parser_name)
    if not module_path or not class_name:
        raise ValueError(f"Unknown parser: {parser_name}")
    return module_path, class_name
