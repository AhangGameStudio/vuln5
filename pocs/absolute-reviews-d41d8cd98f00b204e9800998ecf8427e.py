# -*- coding: utf-8 -*-
# POC: Various Affected Software  (Various Versions) - Cross-Site Request Forgery Bypass  [severity: medium]
# 源文件: absolute-reviews-d41d8cd98f00b204e9800998ecf8427e.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'absolute-reviews-d41d8cd98f00b204e9800998ecf8427e',
 'info': {'name': 'Various Affected Software  (Various Versions) - Cross-Site Request Forgery '
                  'Bypass',
          'author': 'topscoder',
          'severity': 'medium',
          'description': 'Over 70 plugins and themes were vulnerable to Cross-Site Request Forgery '
                         'due to improperly implemented nonce protection that could be bypassed.',
          'reference': None,
          'classification': {'cvss-metrics': None, 'cvss-score': None, 'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/plugins/absolute-reviews/',
                       'google-query': 'inurl:"/wp-content/plugins/absolute-reviews/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-plugin,absolute-reviews,medium'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/plugins/absolute-reviews/readme.txt'],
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
                        {'type': 'word', 'words': ['absolute-reviews'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '<=  1.0.8')"]}]}]}
