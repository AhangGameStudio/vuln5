# -*- coding: utf-8 -*-
# POC: AccessPress Themes and Plugin <= Various Versions - Cross-Site Request Forgery  [severity: medium]
# 源文件: access-demo-importer-d41d8cd98f00b204e9800998ecf8427e.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'access-demo-importer-d41d8cd98f00b204e9800998ecf8427e',
 'info': {'name': 'AccessPress Themes and Plugin <= Various Versions - Cross-Site Request Forgery',
          'author': 'topscoder',
          'severity': 'medium',
          'description': 'A WordPress plugin and several WordPress themes developed by AccessPress '
                         'Themes are vulnerable to cross-site request forgery via the '
                         'plugin_activation_callback and plugin_deactivate_callback functions, '
                         'called via AJAX actions, that were missing capability checks and nonce '
                         'validation. This makes it possible for unauthenticated attackers to '
                         'deactivate and activate arbitrary plugins, granted they could trick a '
                         'site administrator into performing an action such as clicking a link. '
                         'This could be used to deactivate security plugins and exploit other '
                         'potential vulnerabilities.',
          'reference': None,
          'classification': {'cvss-metrics': None, 'cvss-score': None, 'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/plugins/access-demo-importer/',
                       'google-query': 'inurl:"/wp-content/plugins/access-demo-importer/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-plugin,access-demo-importer,medium'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/plugins/access-demo-importer/readme.txt'],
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
                        {'type': 'word', 'words': ['access-demo-importer'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '<=  1.0.6')"]}]}]}
