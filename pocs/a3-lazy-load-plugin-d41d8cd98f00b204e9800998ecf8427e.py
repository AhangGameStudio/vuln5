# -*- coding: utf-8 -*-
# POC: a3 Lazy Load <= 2.6.0 - Cross-Site Request Forgery to Settings Reset
  [severity: high]
# 源文件: a3-lazy-load-plugin-d41d8cd98f00b204e9800998ecf8427e.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'a3-lazy-load-plugin-d41d8cd98f00b204e9800998ecf8427e',
 'info': {'name': 'a3 Lazy Load <= 2.6.0 - Cross-Site Request Forgery to Settings Reset\n',
          'author': 'topscoder',
          'severity': 'high',
          'description': 'The following plugins for WordPress are vulnerable to Cross-Site Request '
                         'Forgery:\n'
                         '                                \n'
                         '                                a3 Lazy Load (<= 2.6.0), Contact Us Page '
                         '– Contact People (<= 3.6.1), a3 Portfolio (<= 3.0.1), Dynamic Product '
                         'Gallery for WooCommerce (3.0.1), a3 Responsive Slider (<= 2.2.0), '
                         'Compare Products for WooCommerce (<= 2.8.2), Products Quick View for '
                         'WooCommerce (<= 2.0.1), Product Sort and Display for WooCommerce (<= '
                         '2.2.2), Product Widget Slider for WooCommerce (), WP Email Template (<= '
                         '2.6.2).\n'
                         '                                \n'
                         '                                This is due to missing nonce validation '
                         'on the reset_settings() function. This makes it possible for '
                         "unauthenticated attackers to reset the plugin's settings via a forged "
                         'request granted they can trick a site administrator into performing an '
                         'action such as clicking on a link.\n',
          'reference': ['https://www.wordfence.com/threat-intel/vulnerabilities/id/0a5a0ca6-f355-4110-a533-04e46c741ec9?source=api-prod'],
          'classification': {'cvss-metrics': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H',
                             'cvss-score': 8.8,
                             'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/plugins/a3-lazy-load/',
                       'google-query': 'inurl:"/wp-content/plugins/a3-lazy-load/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-plugin,a3-lazy-load,high'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/plugins/a3-lazy-load/readme.txt'],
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
                        {'type': 'word', 'words': ['a3-lazy-load'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '<= 2.6.0')"]}]}]}
