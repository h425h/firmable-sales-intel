"""Find the independent zstd frames in a scan file and stream each one in parallel.

A raw file is a sequence of zstd frames that can each be decompressed on their own.
Indexing the frame boundaries (by reading only frame and block headers) lets N workers
process one file in parallel without decompressing it to disk.

Lines can be split across a frame boundary, so each worker returns the bytes before its
first newline (`head`) and after its last newline (`tail`); the caller stitches
tail[i] + head[i+1] back into whole lines.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Iterator

import zstandard

ZSTD_MAGIC = 0xFD2FB528
CHUNK = 16 * 1024 * 1024


@dataclass(frozen=True)
class Frame:
    index: int
    offset: int
    size: int


def index_frames(path: str, cache: bool = True) -> list[Frame]:
    """Return each frame's byte range, cached next to the file as <path>.frames.json."""
    import json
    import os

    cache_path = path + ".frames.json"
    stat = os.stat(path)
    if cache and os.path.exists(cache_path):
        c = json.load(open(cache_path))
        if c["size"] == stat.st_size and c["mtime"] == int(stat.st_mtime):
            return [Frame(*fr) for fr in c["frames"]]
    frames = _walk_frames(path)
    if cache:
        with open(cache_path, "w") as w:
            json.dump({"size": stat.st_size, "mtime": int(stat.st_mtime),
                       "frames": [[fr.index, fr.offset, fr.size] for fr in frames]}, w)
    return frames


def _walk_frames(path: str) -> list[Frame]:
    """Walk frame and block headers (no decompression) and return each frame's byte range."""
    frames: list[Frame] = []
    with open(path, "rb") as f:
        f.seek(0, 2)
        end = f.tell()
        pos = 0
        while pos < end:
            f.seek(pos)
            magic = struct.unpack("<I", f.read(4))[0]
            if magic & 0xFFFFFFF0 == 0x184D2A50:  # skippable frame
                (n,) = struct.unpack("<I", f.read(4))
                pos += 8 + n
                continue
            if magic != ZSTD_MAGIC:
                raise ValueError(f"bad zstd magic at byte {pos}")
            fhd = f.read(1)[0]
            fcs_flag, single, checksum, dict_flag = fhd >> 6, (fhd >> 5) & 1, (fhd >> 2) & 1, fhd & 3
            hdr = 4 + 1 + (0 if single else 1) + (0, 1, 2, 4)[dict_flag]
            hdr += ((1 if single else 0), 2, 4, 8)[fcs_flag]
            p = pos + hdr
            while True:
                f.seek(p)
                b = f.read(3)
                h = b[0] | (b[1] << 8) | (b[2] << 16)
                last, btype, bsize = h & 1, (h >> 1) & 3, h >> 3
                p += 3 + (1 if btype == 1 else bsize)
                if last:
                    break
            if checksum:
                p += 4
            frames.append(Frame(len(frames), pos, p - pos))
            pos = p
    return frames


class _Bounded:
    """Read-only view of `size` bytes of a file starting at `offset`, so the decompressor
    can never run past the end of its frame (read_across_frames=False alone doesn't stop
    later read() calls from continuing into the next frame)."""

    def __init__(self, f, offset: int, size: int):
        f.seek(offset)
        self.f, self.left = f, size

    def read(self, n: int = -1) -> bytes:
        if self.left <= 0:
            return b""
        n = self.left if n is None or n < 0 else min(n, self.left)
        b = self.f.read(n)
        self.left -= len(b)
        return b


def iter_frame_lines(path: str, frame: Frame) -> tuple[bytes, Iterator[bytes], list[bytes]]:
    """Decompress one frame. Returns (head, iterator over whole lines, [tail]).
    `tail` is filled in once the iterator is exhausted."""
    tail: list[bytes] = [b""]
    f = open(path, "rb")
    reader = zstandard.ZstdDecompressor().stream_reader(_Bounded(f, frame.offset, frame.size), read_size=CHUNK)
    first = reader.read(CHUNK)
    nl = first.find(b"\n")
    if frame.index == 0:
        head, buf = b"", first
    elif nl == -1:
        head, buf = first, b""
    else:
        head, buf = first[: nl + 1], first[nl + 1 :]

    def lines() -> Iterator[bytes]:
        nonlocal buf
        while True:
            *complete, buf = buf.split(b"\n")
            yield from (ln for ln in complete if ln)
            chunk = reader.read(CHUNK)
            if not chunk:
                break
            buf += chunk
        tail[0] = buf
        reader.close()
        f.close()

    return head.rstrip(b"\n"), lines(), tail


def run_parallel(path: str, worker: Callable, frames: list[Frame], processes: int):
    """Run worker(path, frame) for each frame in a process pool; yield results as they finish."""
    from concurrent.futures import ProcessPoolExecutor, as_completed

    with ProcessPoolExecutor(max_workers=processes) as pool:
        futs = [pool.submit(worker, path, fr) for fr in frames]
        for fut in as_completed(futs):
            yield fut.result()
