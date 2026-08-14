# -*- coding: utf-8 -*-
# POC: 5 Star (Unspecified Version) - Cross-Site Request Forgery to Arbitrary File Upload  [severity: high]
# 源文件: 5star-6d6f52d617e0e68dde0f7f7c86a75d84.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': '5star-6d6f52d617e0e68dde0f7f7c86a75d84',
 'info': {'name': '5 Star (Unspecified Version) - Cross-Site Request Forgery to Arbitrary File '
                  'Upload',
          'author': 'topscoder',
          'severity': 'high',
          'description': 'The 5 Star theme for WordPress is vulnerable to Arbitrary File Upload '
                         'via CSRF. This makes it possible for unauthenticated attackers to gain '
                         'otherwise unauthorized access to actions that will allow for remote file '
                         'upload.',
          'reference': ['https://en.0day.today/exploits/22091',
                        'https://patchstack.com/database/vulnerability/5-star/wordpress-5star-theme-cross-site-request-forgery',
                        'https://wpscan.com/vulnerability/80537e03-34fd-47c7-8a8c-6002b109a726',
                        'https://templatic.com/wordpress-hotel-themes/5-star',
                        'https://themesinfo.com/5star-best-hotel-wordpress-theme-bp7m/palmspelicancove.com-h94z2'],
          'classification': {'cvss-metrics': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H',
                             'cvss-score': 8.8,
                             'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/themes/5star/',
                       'google-query': 'inurl:"/wp-content/themes/5star/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-theme,5star,high'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/themes/5star/style.css'],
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
                        {'type': 'word', 'words': ['5star'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '>0')"]}]}]}
