"""Fail-closed input tests and assertions over the pinned execution receipts."""
from pathlib import Path
import json
import struct
import tempfile
import unittest
import storage_chain_009 as p

R=Path(__file__).with_name('STORAGE-CHAIN-009.json')

class StorageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receipt=json.loads(R.read_bytes())

    def test_bad_basename_refused(self):
        for name in ('','../LK841_17.fnt','\\Windows\\LK841_17.fnt','other:stream','a\x00b','ж', 'f'*64):
            with self.subTest(name=name),self.assertRaises(ValueError):
                p.choose_path(name)
        self.assertEqual(p.choose_path('x'),b'x\x00\x00\x00')

    def test_bad_pinned_payload_refused(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'private.tmp'
            f.write_bytes(b'stock')
            self.assertEqual(p.pin(f,p.sha(b'stock')),b'stock')
            f.write_bytes(b'altered')
            with self.assertRaises(ValueError):
                p.pin(f,p.sha(b'stock'))

    def test_span_overrun_refused(self):
        self.assertTrue(p.scope(((10,20),),12,8))
        self.assertFalse(p.scope(((10,20),),12,9))
        self.assertFalse(p.scope(((10,20),),12,-1))

    def test_structural_writer_contract(self):
        raw=struct.pack('<7I',7,4,5,6663,6663,1,2)
        row=p.meta_oracle(raw,'LK841_17.fnt')
        self.assertEqual(len(row),300)
        self.assertEqual(struct.unpack_from('<I',row,32)[0],6663)
        self.assertEqual(struct.unpack_from('<I',row,0)[0],0x47)

    def test_true_local_selection_not_handles(self):
        s=self.receipt['detached_name_selection']
        cases=s['cases']
        self.assertEqual(len(cases),10)
        self.assertFalse(s['file_handle_observed'])
        self.assertEqual(sorted(tuple(x['type_ordinal_pair']) for x in cases.values() if x['matched']),
                         [(33,2),(33,2),(33,4),(33,4)])
        self.assertEqual(sorted(x['next_stock_enumeration_index'] for x in cases.values() if not x['matched']),
                         [3,3,3,5,5,5])
        self.assertEqual(sum(bool(x['loader_cold_nls_reads']) for x in cases.values()),6)

    def test_boot_boundaries_have_noninterchangeable_meanings(self):
        b=self.receipt['boot_execution']
        self.assertEqual(b['stock_romhdr_caller_continuity']['boundary']['missing_read'],'0xff000010')
        self.assertEqual(b['actual_lock_constructor_prefix']['boundary']['kind'],'instruction_fetch')
        self.assertFalse(b['actual_native_kdata_helper_copy']['real_mmu_started'])
        for case in b['isolated_original_allocator_prefixes'].values():
            self.assertFalse(case['attempted_process_or_thread_creation'])
        for key in ('lock_constructor_with_only_copied_helper_projection','first_process_constructor_prefix'):
            v=b[key]['boundary']
            self.assertEqual(v['kind'],'prerequisite_stop_before_allocator_reads')
            self.assertFalse(v['following_allocation_attempted'])

    def test_no_false_system_pass(self):
        self.assertEqual(self.receipt['release'],'NO_GO')
        for k in ('actual_cold_ce_boot','system_apis_registered','real_w32h_handle','live_rom_bytes',
                  'cdfs_mounted','physical_test','provided_external_state'):
            self.assertIs(self.receipt[k],False)

if __name__=='__main__':
    unittest.main()
