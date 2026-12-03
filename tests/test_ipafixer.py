#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os
import struct
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import fixtures  # noqa: E402
import ipafixer  # noqa: E402

TARGET = 0x00110000  # 17.0.0


def tmpfile(data):
    fd, path = tempfile.mkstemp(suffix=".bin")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


class TestThin(unittest.TestCase):
    def setUp(self):
        self.raw = fixtures.build_macho()
        self.path = tmpfile(self.raw)

    def tearDown(self):
        os.remove(self.path)

    def _fix(self):
        m = ipafixer.MachOFile(self.path)
        notes = []
        weak = set()
        for sl in m.slices:
            sl.set_minos(TARGET, TARGET, notes)
            weak |= set(sl.patch_chained_imports(["MTL4"], notes))
            weak |= set(sl.patch_bind_opcodes(["MTL4"], notes))
            weak |= set(sl.patch_symtab(["MTL4"], notes))
        m.save()
        return notes, weak

    def test_size_unchanged(self):
        self._fix()
        self.assertEqual(os.path.getsize(self.path), len(self.raw))

    def test_minos_lowered(self):
        self._fix()
        raw = open(self.path, "rb").read()
        self.assertEqual(fixtures.read_minos(raw), TARGET)

    def test_sdk_untouched(self):
        self._fix()
        raw = open(self.path, "rb").read()
        off = fixtures.cmd_offsets(raw)[0x32]
        self.assertEqual(struct.unpack_from("<I", raw, off + 16)[0], 0x001A0000)

    def test_chained_weak_bits(self):
        self._fix()
        raw = open(self.path, "rb").read()
        got = dict(fixtures.chained_import_values(raw))
        self.assertTrue(got["_OBJC_CLASS_$_MTL4LibraryDescriptor"])
        self.assertTrue(got["_MTL4CommandQueue"])
        self.assertFalse(got["_OBJC_CLASS_$_NSString"])

    def test_bind_opcode_flag(self):
        self._fix()
        raw = open(self.path, "rb").read()
        info = fixtures.cmd_offsets(raw)[0x80000022]
        bind_off, bind_size = struct.unpack_from("<II", raw, info + 16)
        stream = raw[bind_off:bind_off + bind_size]
        i = stream.find(b"_OBJC_CLASS_$_MTL4LibraryDescriptor")
        self.assertNotEqual(i, -1)
        self.assertEqual(stream[i - 1], 0x41)  # 0x40 | WEAK_IMPORT
        j = stream.find(b"_OBJC_CLASS_$_NSString")
        self.assertEqual(stream[j - 1], 0x40)

    def test_symtab_n_desc(self):
        self._fix()
        raw = open(self.path, "rb").read()
        sym = fixtures.cmd_offsets(raw)[0x02]
        symoff = struct.unpack_from("<I", raw, sym + 8)[0]
        n_desc = struct.unpack_from("<h", raw, symoff + 6)[0]
        self.assertTrue(n_desc & 0x40)

    def test_idempotent(self):
        self._fix()
        m = ipafixer.MachOFile(self.path)
        notes = []
        weak = []
        for sl in m.slices:
            sl.set_minos(TARGET, TARGET, notes)
            weak += sl.patch_chained_imports(["MTL4"], notes)
        self.assertEqual(weak, [])
        self.assertTrue(any("跳过" in n for n in notes))


class TestFat(unittest.TestCase):
    def test_both_slices(self):
        a = fixtures.build_macho(minos=0x001A0000)
        b = fixtures.build_macho(minos=0x001A0000, with_chained=False)
        raw = fixtures.wrap_fat([a, b])
        path = tmpfile(raw)
        try:
            m = ipafixer.MachOFile(path)
            self.assertEqual(len(m.slices), 2)
            notes = []
            for sl in m.slices:
                sl.set_minos(TARGET, TARGET, notes)
                sl.patch_chained_imports(["MTL4"], notes)
            m.save()
            out = open(path, "rb").read()
            self.assertEqual(len(out), len(raw))
            n = struct.unpack_from(">I", out, 4)[0]
            for i in range(n):
                _, _, off, size = struct.unpack_from(">IIII", out, 8 + 20 * i)
                self.assertEqual(fixtures.read_minos(out, off), TARGET)
        finally:
            os.remove(path)


class TestIpaEndToEnd(unittest.TestCase):
    def test_cli(self):
        raw = fixtures.build_macho()
        work = tempfile.mkdtemp()
        ipa = os.path.join(work, "in.ipa")
        out = os.path.join(work, "out.ipa")
        with zipfile.ZipFile(ipa, "w") as zf:
            zi = zipfile.ZipInfo("Payload/Test.app/Test")
            zi.external_attr = (0o100755 << 16)
            zf.writestr(zi, raw)
            zf.writestr("Payload/Test.app/Info.plist", b"<?xml?><plist/>")
        rc = ipafixer.main(["-i", ipa, "-o", out, "--sign", "none"])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(out))
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            self.assertIn("Payload/Test.app/Test", names)
            patched = zf.read("Payload/Test.app/Test")
        self.assertEqual(len(patched), len(raw))
        self.assertEqual(fixtures.read_minos(patched), TARGET)
        mode = None
        with zipfile.ZipFile(out) as zf:
            for i in zf.infolist():
                if i.filename == "Payload/Test.app/Test":
                    mode = (i.external_attr >> 16) & 0o777
        self.assertEqual(mode, 0o755)


if __name__ == "__main__":
    unittest.main(verbosity=2)
