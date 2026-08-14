# -*- coding: utf-8 -*-
# POC: Git仓库配置泄露(.git/config)  [severity: high]
# 源文件: git-config-exposure.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'git-config-exposure',
 'info': {'name': 'Git仓库配置泄露(.git/config)',
          'author': 'vuln4',
          'severity': 'high',
          'tags': 'exposure,git'},
 'http': [{'method': 'GET',
           'path': ['{{BaseURL}}/.git/config'],
           'matchers-condition': 'and',
           'matchers': [{'type': 'word',
                         'part': 'body',
                         'words': ['[core]', 'repositoryformatversion']}]}]}
