# -*- coding: utf-8 -*-
# POC: Slideshow, Image Slider by 2J  <= 1.3.31 - Authorization Bypass  [severity: high]
# 源文件: 2j-slideshow-d41d8cd98f00b204e9800998ecf8427e.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': '2j-slideshow-d41d8cd98f00b204e9800998ecf8427e',
 'info': {'name': 'Slideshow, Image Slider by 2J  <= 1.3.31 - Authorization Bypass',
          'author': 'topscoder',
          'severity': 'high',
          'description': 'The 2J-SlideShow Plugin for WordPress is vulnerable to authorization '
                         "bypass due to a missing capability check on the 'twoj_slideshow_setup' "
                         'function called via the wp_ajax_twoj_slideshow_setup AJAX action in '
                         'versions up to, and including, 1.3.31. This makes it possible for '
                         'authenticated attackers (Subscriber, or above level access) to allow '
                         'attackers to perform otherwise restricted actions and subsequently '
                         'deactivate any plugins on the blog.',
          'reference': None,
          'classification': {'cvss-metrics': None, 'cvss-score': None, 'cve-id': None},
          'metadata': {'fofa-query': 'wp-content/plugins/2j-slideshow/',
                       'google-query': 'inurl:"/wp-content/plugins/2j-slideshow/"',
                       'shodan-query': 'vuln:'},
          'tags': 'cve,wordpress,wp-plugin,2j-slideshow,high'},
 'http': [{'method': 'GET',
           'redirects': True,
           'max-redirects': 3,
           'path': ['{{BaseURL}}/wp-content/plugins/2j-slideshow/readme.txt'],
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
                        {'type': 'word', 'words': ['2j-slideshow'], 'part': 'body'},
                        {'type': 'dsl', 'dsl': ["compare_versions(version, '<=  1.3.31')"]}]}]}
