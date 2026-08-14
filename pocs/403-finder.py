# -*- coding: utf-8 -*-
# POC: Labda 403 finder  [severity: info]
# 源文件: 403-finder.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'Labda_403_Finder',
 'info': {'name': 'Labda 403 finder',
          'severity': 'info',
          'author': 'Labda',
          'description': 'Determines 403 Forbidden',
          'tags': 'find, web, 403, Forbidden',
          'reference': 'https://thelabda.com'},
 'requests': [{'method': 'GET',
               'path': ['{{BaseURL}}'],
               'matchers-condition': 'or',
               'matchers': [{'type': 'status', 'name': 'forbidden', 'status': [403]},
                            {'type': 'word',
                             'name': 'forbidden',
                             'words': ['Forbidden'],
                             'part': 'header'}]}]}
