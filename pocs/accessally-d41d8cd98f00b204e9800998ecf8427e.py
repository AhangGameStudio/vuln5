# -*- coding: utf-8 -*-
# POC: AccessAlly < 3.3.2 - Arbitrary Code Execution  [severity: low]
# 源文件: accessally-d41d8cd98f00b204e9800998ecf8427e.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'accessally-d41d8cd98f00b204e9800998ecf8427e',
 'info': {'name': 'AccessAlly < 3.3.2 - Arbitrary Code Execution',
          'author': 'topscoder',
          'severity': 'low',
          'description': 'The AccessAlly plugin for WordPress is vulnerable to Arbitrary Code '
                         'Execution in versions before 3.3.2 via the login_error function. This '
                         'allows unauthenticated attackers to execute code on the server.',
          'reference': None,
          'classification': {'cvss-metrics': None, 'cvss-score': None, 'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/plugins/accessally/',
                       'google-query': 'inurl:"/wp-content/plugins/accessally/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-plugin,accessally,low'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/plugins/accessally/readme.txt'],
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
                        {'type': 'word', 'words': ['accessally'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '<= 3.3.2')"]}]}]}
