"""Unit tests for PwnDoc-NG export reporting standards."""

import unittest

from scanner_modules.pwndoc_export import _build_payload


class PwnDocExportStandardsTests(unittest.TestCase):
    def test_local_network_caps_critical_to_high_and_uses_adjacent_cvss(self):
        group = {
            'title': 'SMB PrintNightmare',
            'severity': 'Critical',
            'findings': [{'description': 'VULNERABLE', 'hosts': ['192.0.2.10']}],
        }
        payload = _build_payload(group, 'Yerel Ağ Sızma Testi', {})
        self.assertEqual(3, payload['priority'])
        self.assertTrue(payload['cvssv3'].startswith('CVSS:3.1/AV:A/'))
        self.assertIn('yüksek', payload['description'])
        self.assertNotIn('kritik', payload['description'].lower())

    def test_web_category_keeps_critical_priority_and_web_custom_fields(self):
        group = {
            'title': 'Web RCE',
            'severity': 'Critical',
            'findings': [{'description': 'CVE-2025-1234', 'hosts': ['192.0.2.20:443']}],
        }
        payload = _build_payload(group, 'Web Uygulama Sızma Testi', {})
        self.assertEqual(4, payload['priority'])
        self.assertTrue(payload['cvssv3'].startswith('CVSS:3.1/AV:N/'))
        self.assertIn('kritik', payload['description'])
        labels = [item['customField']['label'] for item in payload['customFields']]
        self.assertEqual(['isetkisi', 'kokneden', 'erisimnoktasi', 'kullaniciprofili'], labels)
        display_subs = {item['customField']['displaySub'] for item in payload['customFields']}
        self.assertEqual({'Web Uygulama Sızma Testi'}, display_subs)
        self.assertNotIn('basari_durumu', labels)

    def test_category_normalization_handles_ascii_variant_for_both_ceiling_and_custom_fields(self):
        group = {
            'title': 'SMB Coercion',
            'severity': 'Critical',
            'findings': [{'description': 'VULNERABLE', 'hosts': ['192.0.2.15']}],
        }
        payload = _build_payload(group, 'Yerel Ag Sizma Testi', {})
        self.assertEqual(3, payload['priority'])
        self.assertTrue(payload['cvssv3'].startswith('CVSS:3.1/AV:A/'))
        labels = [item['customField']['label'] for item in payload['customFields']]
        self.assertEqual(['isetkisi', 'kokneden', 'erisimnoktasi', 'kullaniciprofili'], labels)
        display_subs = {item['customField']['displaySub'] for item in payload['customFields']}
        self.assertEqual({'Yerel Ağ Sızma Testi'}, display_subs)

    def test_remediation_uses_docx_safe_bullet_paragraphs(self):
        group = {
            'title': 'SMB İmzalama Eksikliği',
            'severity': 'Medium',
            'findings': [{'description': 'signing:False', 'hosts': ['192.0.2.30']}],
        }
        payload = _build_payload(group, 'Yerel Ağ Sızma Testi', {})
        rem = payload['remediation']
        self.assertIn('<p>• <strong>', rem)
        self.assertNotIn('<ul>', rem)
        self.assertNotIn('<li>', rem)

    def test_local_network_custom_fields_exclude_red_team_and_web_fields(self):
        group = {
            'title': 'SMB Paylaşımı',
            'severity': 'High',
            'findings': [{'description': 'dept_rw READ,WRITE', 'hosts': ['192.0.2.10']}],
        }
        payload = _build_payload(group, 'Yerel Ağ Sızma Testi', {})
        labels = [item['customField']['label'] for item in payload['customFields']]
        self.assertEqual(['isetkisi', 'kokneden', 'erisimnoktasi', 'kullaniciprofili'], labels)
        display_subs = {item['customField']['displaySub'] for item in payload['customFields']}
        self.assertEqual({'Yerel Ağ Sızma Testi'}, display_subs)


if __name__ == '__main__':
    unittest.main()
