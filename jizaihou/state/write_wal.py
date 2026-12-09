"""Durable native write records and explicit, identity-checked recovery."""
from __future__ import annotations

import ntpath
import re
import uuid

from jizaihou.backends.win32_memory import MemoryAccessError


class WriteAheadLog:
    def __init__(self, storage):
        self.storage = storage

    def prepare(self, slot, path, address, kind, before, after, source):
        modules = slot._backend.list_modules(slot.pid)
        root = re.match(r"\[?([^\[\]+:]+)\+0[xX]", path)
        matching = [m for m in modules if ntpath.basename(m.name).casefold() ==
                    ntpath.basename(root[1]).casefold()] if root else [
                        m for m in modules if m.base_address <= address < m.base_address + m.size]
        module = matching[0] if len(matching) == 1 else None
        wal_id = uuid.uuid4().hex
        self.storage.insert_write_wal(dict(
            wal_id=wal_id, slot_id=slot.slot_id, pid=slot.pid, resolved_path=path,
            address=f"{address:#x}", module_name=ntpath.basename(module.name) if module else "",
            module_base=f"{module.base_address:#x}" if module else None, value_type=kind,
            before_bytes=before.hex(), after_bytes=after.hex(), source=source))
        return wal_id

    def finish(self, wal_id, status, *, error=""):
        self.storage.update_write_wal_status(wal_id, status, error=error)

    def list(self, *, slot_id=None, status=None, wal_id=None, limit=50):
        from jizaihou.state.native_slot import _codec, _decode

        rows = self.storage.list_write_wal(slot_id=slot_id, status=status, wal_id=wal_id, limit=limit)
        for row in rows:
            row.update(target=row["slot_id"], path=row["resolved_path"])
            for key in ("before", "after"):
                data = bytes.fromhex(row[key + "_bytes"])
                row[key] = _decode(row["value_type"], data) if len(data) == _codec(row["value_type"]).size else None
        return rows

    def recover(self, slots, *, slot_id=None, wal_id=None, dry_run=False):
        from jizaihou.state.native_slot import NativeProcessSlot, _codec, _decode

        if type(dry_run) is not bool:
            raise TypeError("dry_run must be boolean")
        rows = self.list(slot_id=slot_id, wal_id=wal_id, limit=1000)
        if wal_id is None:
            rows = [row for row in rows if row["status"] == "pending" or
                    row["status"] == "committed" and row["source"] in {"mutate", "freeze", "redo"}]
        results, preview_writes = [], []
        for row in rows:
            result = {**row, "eligible": False, "reason": ""}
            slot = slots.get(row["slot_id"])
            if not isinstance(slot, NativeProcessSlot):
                result["reason"] = "slot_not_attached"
            else:
                with slot._lock:
                    before, after = bytes.fromhex(row["before_bytes"]), bytes.fromhex(row["after_bytes"])
                    address = int(row["address"], 0)
                    reason = ""
                    if slot._closed:
                        reason = "slot_not_attached"
                    elif slot.pid != row["pid"]:
                        reason = "pid_mismatch"
                    elif not any(p.pid == slot.pid for p in slot._backend.list_processes()):
                        reason = "process_not_alive"
                    elif row["status"] not in {"pending", "committed"}:
                        reason = "not_recoverable"
                    elif slot.inspect_only:
                        reason = "readonly_slot"
                    if not reason and row["module_name"]:
                        modules = [m for m in slot._backend.list_modules(slot.pid)
                                   if ntpath.basename(m.name).casefold() == row["module_name"].casefold()]
                        if len(modules) != 1 or modules[0].base_address != int(row["module_base"], 0):
                            reason = "module_base_mismatch"
                    if not reason:
                        if slot._guard is not None:
                            slot._guard.check(slot._backend, slot.pid)
                        try:
                            resolved = slot._resolve(row["resolved_path"], aliases=False)[1]
                            current = bytearray(slot._read(address, len(before)))
                            for sid, previous_address, previous_data in preview_writes:
                                start, end = max(address, previous_address), min(address + len(current),
                                                                               previous_address + len(previous_data))
                                if sid == slot.slot_id and start < end:
                                    current[start - address:end - address] = previous_data[
                                        start - previous_address:end - previous_address]
                            if len(before) != len(after) or len(before) != _codec(row["value_type"]).size:
                                reason = "byte_length_mismatch"
                            elif resolved != address:
                                reason = "resolved_address_mismatch"
                            elif row["status"] == "committed" and current != after:
                                reason = "current_value_mismatch"
                        except (MemoryAccessError, ValueError, TypeError) as exc:
                            reason = f"address_unreadable: {exc}"
                    result.update(eligible=not reason, reason=reason)
                    if not reason and dry_run:
                        preview_writes.append((slot.slot_id, address, before))
                    if not reason and not dry_run:
                        slot._write("recover", f"{address:#x}:{row['value_type']}",
                                    _decode(row["value_type"], before))
                        self.finish(row["wal_id"], "rolled_back")
                        result["status"] = "rolled_back"
            results.append(result)
        return dict(dry_run=dry_run, results=results,
                    recovered_count=sum(r["eligible"] for r in results) if not dry_run else 0,
                    rejected_count=sum(not r["eligible"] for r in results))
