# -*- coding: utf-8 -*-
# POC: Locomotive  [severity: high]
# 源文件: 45 - T10.yml  (由 poc2py.py 从 YAML 精确转换, 1:1 镜像)
# Python 脚本 POC: vuln5.py 加载器 exec 后提取模块级 POC 字典, 语义与 YAML 完全一致
# 5 要素: info(名称/等级) / http[].method|path(目标) / payloads(载荷) /
#          http[].matchers(状态码/返回信息) / extractors(指纹提取)
POC = {'id': 'Locomotive-CMS-subdomain-takeover',
 'info': {'name': 'Locomotive',
          'author': 'hacktifycs',
          'severity': 'high',
          'description': 'An adversary can perform a full subdomain-takeover on locomotive CMS.',
          'reference': 'unknown',
          'tags': 'locomotive,cms,subdomain-takeover'},
 'requests': [{'raw': ['GET /locomotive/sign_up HTTP/1.1\n'
                       'Host: {{Hostname}}\n'
                       'Cache-Control: max-age=0\n'
                       'Accept: '
                       'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9\n'
                       'Accept-Language: en-US,en;q=0.9\n'
                       'Connection: close\n'
                       '\n'],
               'matchers-condition': 'and',
               'matchers': [{'type': 'word',
                             'words': ['Create an account below to start using Locomotive.'],
                             'part': 'body'},
                            {'type': 'status', 'status': [200]}]}]}
