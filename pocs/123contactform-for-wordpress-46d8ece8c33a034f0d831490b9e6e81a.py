# -*- coding: utf-8 -*-
# POC: 123ContactForm for WordPress <= 1.5.6 - Arbitrary Post Creation  [severity: high]
# 源文件: 123contactform-for-wordpress-46d8ece8c33a034f0d831490b9e6e81a.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': '123contactform-for-wordpress-46d8ece8c33a034f0d831490b9e6e81a',
 'info': {'name': '123ContactForm for WordPress <= 1.5.6 - Arbitrary Post Creation',
          'author': 'topscoder',
          'severity': 'high',
          'description': 'The 123ContactForm for WordPress plugin for WordPress is vulnerable to '
                         'Arbitrary Post Creation in versions up to, and including, 1.5.6. This is '
                         'due to incorrect signature validation on the cfp_new_post function. This '
                         'makes it possible for unauthenticated attackers to create arbitrary '
                         'posts.',
          'reference': ['https://blog.sucuri.net/2021/01/critical-vulnerabilities-in-123contactform-for-wordpress-wordpress-plugin.html'],
          'classification': {'cvss-metrics': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
                             'cvss-score': 7.5,
                             'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/plugins/123contactform-for-wordpress/',
                       'google-query': 'inurl:"/wp-content/plugins/123contactform-for-wordpress/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-plugin,123contactform-for-wordpress,high'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/plugins/123contactform-for-wordpress/readme.txt'],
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
                        {'type': 'word', 'words': ['123contactform-for-wordpress'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '<= 1.5.6')"]}]}]}
