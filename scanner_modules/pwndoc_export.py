"""PwnDoc-NG findings export for nmapconsole scan outputs.

Reuses scanner_modules.reporter parsing/severity logic and converts the
grouped findings into PwnDoc create_finding payloads compatible with the
SyberTürk report template (finding-level custom_fields included).
"""

import html
import json
import os
import re
import unicodedata

from .reporter import HTMLReporter
from .runner import fix_permissions

CVE_PATTERN = re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.IGNORECASE)

# Reporter severity -> PwnDoc priority (client standard).
# 'Info' intentionally absent: export_pwndoc_findings filters Info before payload build.
SEVERITY_PRIORITY = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
SEVERITY_TR = {'Critical': 'kritik', 'High': 'yüksek', 'Medium': 'orta', 'Low': 'düşük', 'Info': 'bilgi'}
PRIORITY_TR = {4: 'kritik', 3: 'yüksek', 2: 'orta', 1: 'düşük'}

LOCAL_NETWORK_CATEGORY_KEY = 'yerel ag sizma testi'


def _normalize_category(value):
    text = str(value or '').strip().translate(str.maketrans({'ı': 'i', 'İ': 'I'}))
    folded = ''.join(
        ch for ch in unicodedata.normalize('NFKD', text) if not unicodedata.combining(ch)
    )
    return ' '.join(folded.casefold().split())

# Baseline CVSSv3 vector per priority; refined by the operator in PwnDoc if needed.
# Local network findings use AV:A and are capped at priority 3 (Yüksek) per SyberTÜRK standard.
CVSS_VECTORS = {
    4: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    3: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    2: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N',
    1: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N',
}
LOCAL_NETWORK_CVSS_VECTORS = {
    3: 'CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    2: 'CVSS:3.1/AV:A/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N',
    1: 'CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N',
}

# CVSS impact letter -> isetkisi (checkbox) option value, mirrored 1:1.
CVSS_IMPACT_OPTIONS = {'C': 'Gizlilik', 'I': 'Bütünlük', 'A': 'Erişilebilirlik'}

KOKNEDEN_CVE = 'Yazılım Güncelleştirme Eksikliği'
KOKNEDEN_DEFAULT = 'Sıkılaştırma Eksikliği'

VULN_TYPE = 'Yerel Ağ Sızma Testi'

# Full inline definitions (verbatim from GET /api/data/custom-fields, SyberTürk
# fork): each emitted custom_fields entry is one of these dicts plus "value".
# Bare ids break /generate on this fork.
DEFAULT_CUSTOM_FIELD_DEFS = [{'_id': '650c794e4bfed19916232cd6',
  'fieldType': 'checkbox',
  'label': 'isetkisi',
  'display': 'finding',
  'displaySub': 'Yerel Ağ Sızma Testi',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'İş Etkisi',
  'text': [{'locale': 'tr', 'value': []}, {'locale': 'en', 'value': []}],
  'options': [{'locale': 'en', 'value': 'Confidentiality'},
              {'locale': 'en', 'value': 'Integrity'},
              {'locale': 'en', 'value': 'Availability'},
              {'locale': 'tr', 'value': 'Gizlilik'},
              {'locale': 'tr', 'value': 'Bütünlük'},
              {'locale': 'tr', 'value': 'Erişilebilirlik'}]},
 {'_id': '650c78fe4bfed19916232cd0',
  'fieldType': 'select',
  'label': 'kokneden',
  'display': 'finding',
  'displaySub': 'Yerel Ağ Sızma Testi',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'Kök Neden',
  'text': [{'locale': 'tr', 'value': ''}, {'locale': 'en', 'value': ''}],
  'options': [{'locale': 'tr', 'value': 'Sistem Güncelleştirme Eksikliği'},
              {'locale': 'tr', 'value': 'Yazılım Güncelleştirme Eksikliği'},
              {'locale': 'tr', 'value': 'Girdi Kontrolü Eksikliği'},
              {'locale': 'tr', 'value': 'Yazılım İş Mantığı Eksikliği'},
              {'locale': 'tr', 'value': 'Şifreleme Hatası Veya Eksikliği'},
              {'locale': 'tr', 'value': 'Kurum Çalışan Kültürü Eksikliği'},
              {'locale': 'tr', 'value': 'Sıkılaştırma Eksikliği'},
              {'locale': 'en', 'value': 'Lack of Software Updates'},
              {'locale': 'en', 'value': 'Lack of Hardening'},
              {'locale': 'en', 'value': 'Lack of System Updates'}]},
 {'_id': '650c79284bfed19916232cd3',
  'fieldType': 'select',
  'label': 'erisimnoktasi',
  'display': 'finding',
  'displaySub': 'Yerel Ağ Sızma Testi',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'Erişim Noktası',
  'text': [{'locale': 'tr', 'value': ''}, {'locale': 'en', 'value': ''}],
  'options': [{'locale': 'tr', 'value': 'İnternet'},
              {'locale': 'tr', 'value': 'Kurum Ağı'},
              {'locale': 'tr', 'value': 'Şube Ağı'},
              {'locale': 'en', 'value': 'Internet'},
              {'locale': 'en', 'value': 'Company Network'},
              {'locale': 'en', 'value': 'Intranet'}]},
 {'_id': '650c796c4bfed19916232cd9',
  'fieldType': 'select',
  'label': 'kullaniciprofili',
  'display': 'finding',
  'displaySub': 'Yerel Ağ Sızma Testi',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'Kullanıcı Profili',
  'text': [{'locale': 'tr', 'value': ''}, {'locale': 'en', 'value': ''}],
  'options': [{'locale': 'tr', 'value': 'Anonim'},
              {'locale': 'tr', 'value': 'Personel'},
              {'locale': 'tr', 'value': 'Misafir'},
              {'locale': 'en', 'value': 'Anonymous'},
              {'locale': 'en', 'value': 'Employee'},
              {'locale': 'en', 'value': 'Guest'}]},
 {'_id': '650c774e4bfed19916232c17',
  'fieldType': 'checkbox',
  'label': 'isetkisi',
  'display': 'finding',
  'displaySub': 'Web Uygulama Sızma Testi',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'İş Etkisi',
  'text': [{'locale': 'tr', 'value': []}, {'locale': 'en', 'value': []}],
  'options': [{'locale': 'tr', 'value': 'Gizlilik'},
              {'locale': 'tr', 'value': 'Bütünlük'},
              {'locale': 'tr', 'value': 'Erişilebilirlik'},
              {'locale': 'en', 'value': 'Confidentiality'},
              {'locale': 'en', 'value': 'Integrity'},
              {'locale': 'en', 'value': 'Availability'}]},
 {'_id': '650c78ca4bfed19916232ccd',
  'fieldType': 'select',
  'label': 'kokneden',
  'display': 'finding',
  'displaySub': 'Web Uygulama Sızma Testi',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'Kök Neden',
  'text': [{'locale': 'tr', 'value': ''}, {'locale': 'en', 'value': ''}],
  'options': [{'locale': 'tr', 'value': 'Sistem Güncelleştirme Eksikliği'},
              {'locale': 'tr', 'value': 'Yazılım Güncelleştirme Eksikliği'},
              {'locale': 'tr', 'value': 'Girdi Kontrolü Eksikliği'},
              {'locale': 'tr', 'value': 'Yazılım İş Mantığı Eksikliği'},
              {'locale': 'tr', 'value': 'Şifreleme Hatası Veya Eksikliği'},
              {'locale': 'tr', 'value': 'Kurum Çalışan Kültürü Eksikliği'},
              {'locale': 'tr', 'value': 'Sıkılaştırma Eksikliği'}]},
 {'_id': '650c789d4bfed19916232cc8',
  'fieldType': 'select',
  'label': 'erisimnoktasi',
  'display': 'finding',
  'displaySub': 'Web Uygulama Sızma Testi',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'Erişim Noktası',
  'text': [{'locale': 'tr', 'value': ''}, {'locale': 'en', 'value': ''}],
  'options': [{'locale': 'tr', 'value': 'Kurum Ağı'},
              {'locale': 'tr', 'value': 'İnternet'},
              {'locale': 'tr', 'value': 'Şube Ağı'},
              {'locale': 'en', 'value': 'Compony Network'},
              {'locale': 'en', 'value': 'Internet'},
              {'locale': 'en', 'value': 'Intranet'}]},
 {'_id': '650c77f04bfed19916232c8d',
  'fieldType': 'select',
  'label': 'kullaniciprofili',
  'display': 'finding',
  'displaySub': 'Web Uygulama Sızma Testi',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'Kullanıcı Profili',
  'text': [{'locale': 'en', 'value': ''}, {'locale': 'tr', 'value': ''}],
  'options': [{'locale': 'tr', 'value': 'Anonim'},
              {'locale': 'tr', 'value': 'Personel'},
              {'locale': 'tr', 'value': 'Misafir'},
              {'locale': 'en', 'value': 'Anonymous'},
              {'locale': 'en', 'value': 'Employee'},
              {'locale': 'en', 'value': 'Guest'}]},
 {'_id': '650c74614bfed19916232ab3',
  'fieldType': 'text',
  'label': 'basari_durumu',
  'display': 'finding',
  'displaySub': 'İleri Seviye Tehdit Simülasyonu',
  'size': 12,
  'offset': 0,
  'required': True,
  'description': 'Senaryo Başarı Durumu',
  'text': [{'locale': 'tr', 'value': ''}, {'locale': 'en', 'value': ''}],
  'options': []}]


def severity_to_priority(severity, cvss_score=None):
    priority = SEVERITY_PRIORITY.get(severity)
    if priority is None and severity:
        # case/whitespace-tolerant fallback for raw scanner severities
        priority = SEVERITY_PRIORITY.get(str(severity).strip().title())
    if priority is not None:
        return priority
    if cvss_score is not None:
        try:
            score = float(cvss_score)
        except (TypeError, ValueError):
            return 2
        if score >= 9.0:
            return 4
        if score >= 7.0:
            return 3
        if score >= 4.0:
            return 2
        return 1
    return 2


def _impact_options(cvss_vector):
    letters = re.findall(r'/(C|I|A):[HL]', cvss_vector or '')
    return [CVSS_IMPACT_OPTIONS[letter] for letter in letters]


def _collect_groups(firm_dir, kinds):
    reporter = HTMLReporter(output_dir=firm_dir)
    for kind in kinds:
        for filename in sorted(os.listdir(firm_dir)):
            filepath = os.path.join(firm_dir, filename)
            if not os.path.isfile(filepath):
                continue
            # raw tool-output dumps (relay lists, hash files) are not scan logs;
            # mirrors reporter.generate_report's skip list
            if filename.endswith(('_relay_list.txt', '_kerberoast.txt', '_asreproast.txt')):
                continue
            if kind == 'nmap' and filename.endswith('.xml'):
                reporter.parse_nmap_xml(filepath)
            elif kind == 'msf' and filename.startswith('msf_results_') and filename.endswith('.txt'):
                reporter.parse_msf_output(filepath)
            elif kind == 'nxc' and filename.startswith('nxc_') and filename.endswith('.txt'):
                reporter.parse_nxc_output(filepath)
            elif kind == 'nuclei' and filename.startswith('nuclei_') and filename.endswith('.jsonl'):
                reporter.parse_nuclei_jsonl(filepath)
    return reporter.data['vulns']


def _is_local_network(category):
    return _normalize_category(category) == LOCAL_NETWORK_CATEGORY_KEY


def _build_payload(group, category, settings):
    title = str(group.get('title') or 'Bilinmeyen Bulgu')
    severity = group.get('severity') or ''
    local_network = _is_local_network(category)
    priority = severity_to_priority(severity)
    if local_network and priority > 3:
        priority = 3
    vector_map = LOCAL_NETWORK_CVSS_VECTORS if local_network else CVSS_VECTORS
    cvss_vector = vector_map[priority]
    impacts = _impact_options(cvss_vector)

    hosts = []
    evidence_parts = []
    references = []
    for entry in group.get('findings', []):
        description = entry.get('description') or ''
        for host in entry.get('hosts', []):
            if host not in hosts:
                hosts.append(host)
        compact = '; '.join(line.strip() for line in description.splitlines() if line.strip())
        if compact:
            evidence_parts.append(compact)
        for cve in CVE_PATTERN.findall(description):
            if cve.upper() not in references:
                references.append(cve.upper())

    scope_text = '\n'.join(sorted(html.escape(host) for host in hosts))
    targets = ', '.join(sorted(hosts)) if hosts else 'hedef sistemler'
    evidence = ' | '.join(evidence_parts)
    esc = html.escape
    sev_tr = PRIORITY_TR.get(priority, SEVERITY_TR.get(severity, 'orta'))

    description_html = (
        f'<p>{esc(title)} başlıklı bulgu, hedef ağ içerisindeki sistem ve servislerde varlığı '
        f'tespit edilen {esc(sev_tr)} seviyesindeki bir güvenlik zafiyetidir.</p>'
        '<p>Bu zafiyetin istismar edilmesi durumunda saldırgan; etkilenen sistem veya servise '
        'yetkisiz erişim sağlayabilir, hassas bilgilere erişebilir, ayrıcalık yükseltebilir veya '
        'servislerin kullanılamaz hale gelmesine neden olabilir.</p>'
    )
    observation_html = (
        f'<p>Gerçekleştirilen güvenlik taramaları kapsamında {esc(targets)} üzerinde {esc(title)} '
        f'zafiyetinin varlığı gözlemlenmiş olup bulgunun şiddeti {esc(sev_tr)} seviyesinde '
        'değerlendirilmiştir.</p>'
    )
    remediation_html = (
        f'<p>• <strong>Güvenlik güncellemelerini uygulayın:</strong> {esc(title)} zafiyetini '
        'gidermek amacıyla ilgili yazılım ve servis üreticisinin yayımladığı güncel güvenlik '
        'yamalarını eksiksiz şekilde yükleyin.</p>'
        '<p>• <strong>Servis yapılandırmalarını sıkılaştırın:</strong> Etkilenen sistemlerde en az '
        'ayrıcalık ilkesi ve güvenli yapılandırma (sıkılaştırma) standartlarını devreye alın.</p>'
        '<p>• <strong>Doğrulama testi gerçekleştirin:</strong> Yapılandırma ve yama '
        'uygulamalarının ardından zafiyetin kapandığını yeniden test ederek doğrulayın.</p>'
    )
    poc_html = (
        f'<p>Yapılan çalışmalarda, {esc(targets)} üzerinde {esc(title)} tespit edilmiştir.'
        + (f' Elde edilen bulgu çıktısı: {esc(evidence)}' if evidence else '')
        + '</p>'
    )

    is_cve_based = bool(references) or 'cve' in title.lower()
    custom_values = {
        'isetkisi': impacts,
        'kokneden': settings.get('kokneden') or (KOKNEDEN_CVE if is_cve_based else KOKNEDEN_DEFAULT),
        'erisimnoktasi': settings.get('erisimnoktasi') or 'Kurum Ağı',
        'kullaniciprofili': settings.get('kullaniciprofili') or 'Anonim',
        'basari_durumu': 'Başarılı',
    }
    normalized_category = _normalize_category(category)
    custom_fields = []
    for definition in DEFAULT_CUSTOM_FIELD_DEFS:
        display_sub = _normalize_category(definition.get('displaySub'))
        if display_sub and normalized_category and display_sub != normalized_category:
            continue
        # PwnDoc-NG create/update API: entry = {customField: <def>, text: <string|array>}.
        # Nested 'value' is read-only server-side; raw 'value' keys are silently dropped.
        custom_fields.append({
            'customField': dict(definition),
            'text': custom_values[definition['label']],
        })

    return {
        'title': title,
        'category': category,
        'priority': priority,
        'cvssv3': cvss_vector,
        'description': description_html,
        'observation': observation_html,
        'remediation': remediation_html,
        'poc': poc_html,
        'scope': scope_text,
        'references': references,
        'vulnType': VULN_TYPE,
        'customFields': custom_fields,
    }


def export_pwndoc_findings(firm_dir, output_file=None, settings=None):
    if not os.path.isdir(firm_dir):
        print(f"Error: Directory {firm_dir} not found.")
        return None
    settings = settings or {}

    # categories must match the PwnDoc-NG fork's live taxonomy (GET /api/data/vulnerability-categories)
    groups = (
        [(group, 'Yerel Ağ Sızma Testi') for group in _collect_groups(firm_dir, ('nmap', 'msf', 'nxc'))]
        + [(group, 'Web Uygulama Sızma Testi') for group in _collect_groups(firm_dir, ('nuclei',))]
    )
    # Info-level findings never go to the client report (clean list policy)
    groups = [(g, c) for g, c in groups if (g.get('severity') or '').lower() != 'info']
    payloads = [_build_payload(group, category, settings) for group, category in groups]

    if output_file is None:
        output_file = os.path.join(firm_dir, 'pwndoc_findings.json')
    tmp_file = output_file + '.tmp'
    with open(tmp_file, 'w') as f:
        json.dump(payloads, f, indent=2, ensure_ascii=False)
    os.replace(tmp_file, output_file)
    fix_permissions(output_file)

    print(f"PwnDoc findings exported: {output_file} ({len(payloads)} findings)")
    return output_file
