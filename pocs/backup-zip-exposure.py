# -*- coding: utf-8 -*-
# POC: 备份压缩包泄露  [severity: high]
# 源文件: backup-zip-exposure.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'backup-zip-exposure',
 'info': {'name': '备份压缩包泄露', 'author': 'vuln4', 'severity': 'high', 'tags': 'exposure,backup'},
 'http': [{'method': 'GET',
           'path': ['{{BaseURL}}/backup.zip'],
           'matchers-condition': 'and',
           'matchers': [{'type': 'binary', 'binary': ['504b0304']}]}]}
