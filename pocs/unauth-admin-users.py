# -*- coding: utf-8 -*-
# POC: 未授权访问-管理员用户接口  [severity: high]
# 源文件: unauth-admin-users.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'unauth-admin-users',
 'info': {'name': '未授权访问-管理员用户接口', 'author': 'vuln4', 'severity': 'high', 'tags': 'unauth'},
 'http': [{'method': 'GET',
           'path': ['{{BaseURL}}/admin/api/users'],
           'matchers-condition': 'and',
           'matchers': [{'type': 'status', 'status': [200]},
                        {'type': 'word', 'part': 'body', 'words': ['superadmin', 'username']}]}]}
