"""Unit tests for SMB printer-queue filtering in HTMLReporter."""

import os
import tempfile
import unittest

from scanner_modules.reporter import HTMLReporter


class ReporterPrinterQueueFilterTests(unittest.TestCase):
    def test_excludes_write_only_printer_queues_and_keeps_drop_and_file_shares(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, 'nxc_smb_user_shares.txt')
            with open(log_path, 'w', encoding='utf-8') as fh:
                fh.write(
                    'SMB 192.0.2.20 445 FS01 [+] Enumerated shares\n'
                    'SMB 192.0.2.20 445 FS01 Share Permissions Remark\n'
                    'SMB 192.0.2.20 445 FS01 ----- ----------- ------\n'
                    'SMB 192.0.2.20 445 FS01 OFFICEPRN01 WRITE Canon Printer\n'
                    'SMB 192.0.2.20 445 FS01 HP Color LaserJet Pro M478f PCL 6 WRITE\n'
                    'SMB 192.0.2.20 445 FS01 Scans-Sharp WRITE\n'
                    'SMB 192.0.2.20 445 FS01 FaxDrop WRITE\n'
                    'SMB 192.0.2.20 445 FS01 app_ro READ\n'
                    'SMB 192.0.2.20 445 FS01 dept_rw READ,WRITE\n'
                )
            reporter = HTMLReporter(output_dir=tmpdir)
            reporter.parse_nxc_output(log_path)
            vulns = reporter.data['vulns']
            self.assertEqual(1, len(vulns))
            desc = vulns[0]['findings'][0]['description']
            # Real file shares and vendor-named drop shares must be kept
            self.assertIn('app_ro', desc)
            self.assertIn('dept_rw', desc)
            self.assertIn('Scans-Sharp', desc)
            self.assertIn('FaxDrop', desc)
            # WRITE-only printer queues (remark or unambiguous driver name) excluded
            self.assertNotIn('OFFICEPRN01', desc)
            self.assertNotIn('LaserJet', desc)

    def test_does_not_exclude_readable_share_even_with_printer_remark(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, 'nxc_smb_user_shares.txt')
            with open(log_path, 'w', encoding='utf-8') as fh:
                fh.write(
                    'SMB 192.0.2.20 445 FS01 [+] Enumerated shares\n'
                    'SMB 192.0.2.20 445 FS01 PrinterDrivers READ,WRITE Canon Printer\n'
                )
            reporter = HTMLReporter(output_dir=tmpdir)
            reporter.parse_nxc_output(log_path)
            vulns = reporter.data['vulns']
            self.assertEqual(1, len(vulns))
            self.assertIn('PrinterDrivers', vulns[0]['findings'][0]['description'])


if __name__ == '__main__':
    unittest.main()
