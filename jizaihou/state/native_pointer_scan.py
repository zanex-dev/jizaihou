"""Bounded, read-only reverse pointer search through a slot's existing backend."""
from bisect import bisect_left, bisect_right
import struct

from jizaihou.backends.win32_memory import MemoryAccessError


def scan_pointer_chains(slot, target_address, *, max_depth=3, max_offset=0x1000,
                        max_chains=64, pointer_size=None, max_region_bytes=1024 * 1024,
                        max_scan_bytes=16 * 1024 * 1024, max_iterations=200000):
    """Return module-rooted paths, retaining an explicit pointer width when overridden."""
    pointer_size = slot.pointer_size if pointer_size is None else pointer_size
    if type(pointer_size) is not int or pointer_size not in (4, 8):
        raise ValueError("pointer_size must be 4 or 8")
    for name, value, low, high in (
        ("target_address", target_address, 1, (1 << (8 * pointer_size)) - 1),
        ("max_depth", max_depth, 1, 5), ("max_offset", max_offset, 0, 0xFFFFFFFF),
        ("max_chains", max_chains, 1, 1024),
        ("max_region_bytes", max_region_bytes, 1, 64 * 1024 * 1024),
        ("max_scan_bytes", max_scan_bytes, 1, 512 * 1024 * 1024),
        ("max_iterations", max_iterations, 1, 5000000),
    ):
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"Invalid {name}")
    with slot._lock:
        slot._alive()
        modules = slot._backend.list_modules(slot.pid)
        pointers, scanned, iterations, truncated = [], 0, 0, False
        ptr_codec = struct.Struct("<I" if pointer_size == 4 else "<Q")
        for region in slot._backend.query_regions(slot._handle):
            iterations += 1
            if iterations > max_iterations or scanned >= max_scan_bytes:
                truncated = True
                break
            size = min(region.size, max_region_bytes, max_scan_bytes - scanned)
            truncated |= size < region.size
            # Align the first chunk so pointers cannot straddle subsequent chunks.
            for offset in range((-region.base_address) % pointer_size, size, 65536):
                length = min(65536, size - offset)
                scanned += length
                try:
                    data = slot._read(region.base_address + offset, length)
                except MemoryAccessError:
                    truncated = True
                    continue
                aligned_end = (length // pointer_size) * pointer_size
                addr_cur = region.base_address + offset
                for (value,) in ptr_codec.iter_unpack(memoryview(data)[:aligned_end]):
                    iterations += 1
                    if iterations > max_iterations:
                        truncated = True
                        break
                    if value:
                        pointers.append((value, addr_cur))
                    addr_cur += pointer_size
                if iterations > max_iterations:
                    break
            if iterations > max_iterations:
                break
        pointers.sort()
        # Traversal retains its own bounded budget after collection is truncated.
        iterations = 0
        chains, seen = [], set()
        frontier = [(target_address, (), (target_address,))]
        for depth in range(max_depth):
            following = []
            for target, offsets, trail in frontier:
                start = bisect_left(pointers, (max(1, target - max_offset),))
                end = bisect_right(pointers, (target, 1 << 64))
                for index in range(start, end):
                    iterations += 1
                    if iterations > max_iterations:
                        return dict(slot_id=slot.slot_id, chains=chains, truncated=True)
                    value, address = pointers[index]
                    if address in trail:
                        continue
                    steps = (target - value,) + offsets
                    for module in modules:
                        iterations += 1
                        if iterations > max_iterations:
                            return dict(slot_id=slot.slot_id, chains=chains, truncated=True)
                        if not module.base_address <= address <= module.base_address + module.size - pointer_size:
                            continue
                        base_offset = address - module.base_address
                        width = f"@{pointer_size}" if pointer_size != slot.pointer_size else ""
                        path = f"[{module.name}+{base_offset:#x}]{width}" + "".join(f"+{step:#x}" for step in steps)
                        if path in seen:
                            continue
                        try:
                            verified = slot.inspect(path)["address"]
                        except MemoryAccessError:
                            continue  # A pointer may have moved since the bounded snapshot.
                        if verified != target_address:
                            continue
                        seen.add(path)
                        chains.append(dict(path=path, module=module.name, base_offset=base_offset,
                                           offsets=list(steps), verified_address=verified))
                        if len(chains) >= max_chains:
                            return dict(slot_id=slot.slot_id, chains=chains, truncated=True)
                    if depth + 1 < max_depth:
                        following.append((address, steps, trail + (address,)))
            frontier = following
            if not frontier:
                break
        return dict(slot_id=slot.slot_id, chains=chains, truncated=truncated)
