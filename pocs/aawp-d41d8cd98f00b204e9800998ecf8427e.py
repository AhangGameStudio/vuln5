# -*- coding: utf-8 -*-
# POC: Amazon Affiliate <= 3.17 - Reflected Cross-Site Scripting  [severity: high]
# 源文件: aawp-d41d8cd98f00b204e9800998ecf8427e.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'aawp-d41d8cd98f00b204e9800998ecf8427e',
 'info': {'name': 'Amazon Affiliate <= 3.17 - Reflected Cross-Site Scripting',
          'author': 'topscoder',
          'severity': 'high',
          'description': 'The Amazon Affiliate plugin for WordPress is vulnerable to Reflected '
                         'Cross-Site Scripting via the ‘tab’ parameter in versions up to, and '
                         'including, 3.17 due to insufficient input sanitization and output '
                         'escaping. This makes it possible for unauthenticated attackers to inject '
                         'arbitrary web scripts in pages that execute if they can successfully '
                         'trick a user into performing an action such as clicking on a link.',
          'reference': None,
          'classification': {'cvss-metrics': None, 'cvss-score': None, 'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/plugins/aawp/',
                       'google-query': 'inurl:"/wp-content/plugins/aawp/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-plugin,aawp,high'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/plugins/aawp/readme.txt'],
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
                        {'type': 'word', 'words': ['aawp'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '<=  3.17')"]}]}]}
