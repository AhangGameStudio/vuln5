# -*- coding: utf-8 -*-
# POC: Detect Abyss Web Server  [severity: info]
# 源文件: abyss-web-server-13.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'abyss-web-server',
 'info': {'name': 'Detect Abyss Web Server',
          'author': 'pussycat0x',
          'severity': 'info',
          'metadata': {'fofa-query': 'app="Abyss-Web-Server"'},
          'tags': 'tech'},
 'requests': [{'method': 'GET',
               'path': ['{{BaseURL}}'],
               'matchers-condition': 'and',
               'matchers': [{'type': 'word',
                             'part': 'body',
                             'words': ['Welcome to Abyss Web Server']},
                            {'type': 'status', 'status': [200]}]}]}
