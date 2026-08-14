# -*- coding: utf-8 -*-
# POC: 3CX Phone System Management Console - Panel Detect  [severity: info]
# 源文件: 3cx-phone-management-panel.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': '3cx-phone-management-panel',
 'info': {'name': '3CX Phone System Management Console - Panel Detect',
          'author': 'idealphase',
          'severity': 'info',
          'description': '3CX Phone System Management Console panel was detected.',
          'reference': ['https://www.3cx.com/',
                        'https://www.3cx.com/phone-system/',
                        'https://medium.com/@frycos/pwning-3cx-phone-management-backends-from-the-internet-d0096339dd88'],
          'classification': {'cvss-metrics': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',
                             'cvss-score': 0,
                             'cwe-id': 'CWE-200'},
          'metadata': {'max-request': 1,
                       'shodan-query': ['http.title:"3CX Phone System Management Console"',
                                        'http.favicon.hash:970132176'],
                       'google-query': 'intitle:"3CX Phone System Management Console"'},
          'tags': 'panel,3cx'},
 'http': [{'method': 'GET',
           'path': ['{{BaseURL}}'],
           'matchers': [{'type': 'word',
                         'words': ['3CX Phone System Management Console',
                                   'Welcome to the 3CX Management Console'],
                         'condition': 'or'}]}]}
