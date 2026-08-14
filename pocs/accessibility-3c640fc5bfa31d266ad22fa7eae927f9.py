# -*- coding: utf-8 -*-
# POC: Accessibility <= 1.0.2 - Authenticated (Administrator+) Stored Cross-Site Scritping  [severity: medium]
# 源文件: accessibility-3c640fc5bfa31d266ad22fa7eae927f9.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'accessibility-3c640fc5bfa31d266ad22fa7eae927f9',
 'info': {'name': 'Accessibility <= 1.0.2 - Authenticated (Administrator+) Stored Cross-Site '
                  'Scritping',
          'author': 'topscoder',
          'severity': 'medium',
          'description': 'The Accessibility plugin for WordPress is vulnerable to Stored '
                         "Cross-Site Scripting via the 'attachments_alt' and 'attachments_title' "
                         'parameters in versions up to, and including, 1.0.2 due to insufficient '
                         'input sanitization and output escaping. This makes it possible for '
                         'authenticated attackers with administrative privileges to inject '
                         'arbitrary web scripts in pages that will execute whenever a user '
                         'accesses an injected page. This only affects multi-site installations '
                         'and installations where unfiltered_html has been disabled.',
          'reference': ['https://plugins.trac.wordpress.org/changeset?sfp_email=&sfph_mail=&reponame=&old=2800464%40accessibility&new=2800464%40accessibility&sfp_email=&sfph_mail='],
          'classification': {'cvss-metrics': 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:N',
                             'cvss-score': 5.5,
                             'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/plugins/accessibility/',
                       'google-query': 'inurl:"/wp-content/plugins/accessibility/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-plugin,accessibility,medium'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/plugins/accessibility/readme.txt'],
           'extractors': [{'type': 'regex',
                           'name': 'version',
                           'part': 'body',
                           'group': 1,
                           'internal': True,
                           'regex': ['(?mi)Stable tag: ([0-9.]+)']},
                          {'type': 'regex',
                           'name': 'version',
                           'part': 'body',
                           'group': 1,
                           'regex': ['(?mi)Stable tag: ([0-9.]+)']}],
           'matchers-condition': 'and',
           'matchers': [{'type': 'status', 'status': [200]},
                        {'type': 'word', 'words': ['accessibility'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '<= 1.0.2')"]}]}]}
