"""Persist registry dedup signatures for supplemental RegBack parsing."""

from __future__ import annotations

import gzip
import json
import os
from typing import Iterable

from processor.parsers.registry.registry_recovery import record_signature

_SIGNATURE_DIRNAME = ".registry_sigs"


def signatures_dir_for_system(system_folder: str) -> str:
    path = os.path.join(system_folder, _SIGNATURE_DIRNAME)
    os.makedirs(path, exist_ok=True)
    return path


def signature_file_path(system_folder: str, processed_file_id: int) -> str:
    return os.path.join(
        signatures_dir_for_system(system_folder),
        f"{processed_file_id}.json.gz",
    )


def save_signatures(
    system_folder: str,
    processed_file_id: int,
    records: Iterable[dict],
) -> None:
    save_signature_tuples(
        system_folder,
        processed_file_id,
        (record_signature(record) for record in records),
    )


def save_signature_tuples(
    system_folder: str,
    processed_file_id: int,
    signatures: Iterable[tuple],
) -> None:
    payload = [list(signature) for signature in signatures]
    path = signature_file_path(system_folder, processed_file_id)
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle)


def load_signatures(system_folder: str, processed_file_id: int) -> set[tuple]:
    path = signature_file_path(system_folder, processed_file_id)
    if not os.path.isfile(path):
        return set()
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        raw = json.load(handle)
    return {tuple(item) for item in raw}


def delete_signatures(system_folder: str, processed_file_id: int) -> None:
    path = signature_file_path(system_folder, processed_file_id)
    if os.path.isfile(path):
        os.remove(path)
