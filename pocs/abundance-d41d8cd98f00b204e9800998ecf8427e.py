# -*- coding: utf-8 -*-
# POC: Abundance (All Versions) - Cross-Site Scripting  [severity: high]
# 源文件: abundance-d41d8cd98f00b204e9800998ecf8427e.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'abundance-d41d8cd98f00b204e9800998ecf8427e',
 'info': {'name': 'Abundance (All Versions) - Cross-Site Scripting',
          'author': 'topscoder',
          'severity': 'high',
          'description': 'The Abundance theme for WordPress is vulnerable to Cross-Site Scripting '
                         'due to insufficient input sanitization and output escaping. This makes '
                         'it possible for unauthenticated attackers to inject arbitrary web '
                         "scripts that execute in a victim's browser.",
          'reference': None,
          'classification': {'cvss-metrics': None, 'cvss-score': None, 'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/unknown/abundance/',
                       'google-query': 'inurl:"/wp-content/unknown/abundance/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-theme,abundance,high'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/themes/abundance/style.css'],
           'extractors': [{'type': 'regex',
                           'name': 'version',
                           'part': 'body',
                           'group': 1,
                           'internal': True,
                           'regex': ['(?mi)Version: ([0-9.]+)']},
                          {'type': 'regex',
                           'name': 'version',
                           'part': 'body',
                           'group': 1,
                           'regex': ['(?mi)Version: ([0-9.]+)']}],
           'matchers-condition': 'and',
           'matchers': [{'type': 'status', 'status': [200]},
                        {'type': 'word', 'words': ['abundance'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '*')"]}]}]}
