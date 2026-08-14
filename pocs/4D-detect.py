# -*- coding: utf-8 -*-
# POC: 4D Detection  [severity: info]
# 源文件: 4D-detect.yaml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': '4D-detect',
 'info': {'name': '4D Detection',
          'author': 'righettod',
          'severity': 'info',
          'description': '4D technology was detected.',
          'reference': ['https://us.4d.com/',
                        'https://doc.4d.com/4Dv18/4D/18.4/URLs-and-Form-Actions.300-5232844.en.html',
                        'https://doc.4d.com/4Dv18/4D/18.4/Information-about-the-Web-Site.300-5232828.en.html'],
          'metadata': {'max-request': 1, 'verified': True, 'shodan-query': 'http.html:"4DACTION/"'},
          'tags': '4D,detect,tech'},
 'http': [{'method': 'GET',
           'path': ['{{BaseURL}}/'],
           'host-redirects': True,
           'max-redirects': 2,
           'matchers-condition': 'and',
           'matchers': [{'type': 'word',
                         'part': 'body',
                         'words': ['/4DACTION/',
                                   '/4DSTATS',
                                   '/4DHTMLSTATS',
                                   '/4DCACHECLEAR',
                                   '/4DWEBTEST'],
                         'condition': 'or'},
                        {'type': 'status', 'status': [200]}],
           'extractors': [{'type': 'regex',
                           'part': 'header',
                           'group': 1,
                           'regex': ['Server:\\s+4D(?:_V[0-9]+)?/([0-9.]+)']}]}]}
