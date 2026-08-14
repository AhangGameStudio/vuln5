# -*- coding: utf-8 -*-
# POC: Publicly accessible access-log file  [severity: low]
# 源文件: access-log.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'access-log-file',
 'info': {'name': 'Publicly accessible access-log file',
          'author': 'sheikhrishad',
          'severity': 'low',
          'metadata': {'max-request': 4},
          'tags': 'logs,exposure'},
 'http': [{'method': 'GET',
           'path': ['{{BaseURL}}/access.log',
                    '{{BaseURL}}/log/access.log',
                    '{{BaseURL}}/logs/access.log',
                    '{{BaseURL}}/application/logs/access.log'],
           'matchers-condition': 'and',
           'matchers': [{'type': 'word', 'words': ['"GET /']},
                        {'type': 'word', 'words': ['text/plain'], 'part': 'header'},
                        {'type': 'status', 'status': [200]}]}]}
