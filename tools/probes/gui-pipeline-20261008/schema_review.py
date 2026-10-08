"""Validate all saved stage output objects against the actual server schema."""
import collections
import jsonschema
from common import load,save
from review_common import rows

schemas={t['name']:t.get('outputSchema') for t in load('tools-list.json')['tools']}
validators={name:jsonschema.Draft202012Validator(schema) for name,schema in schemas.items() if schema}
issues=[];counts=collections.Counter()
for row in rows():
    for stage,reply in row['results'].items():
        tool='ssa' if stage=='ssa_raw' else stage
        if tool not in validators:
            counts['without_schema']+=1;continue
        counts['checked']+=1
        for error in validators[tool].iter_errors(reply.get('data')):
            issues.append({'mode':row['mode'],'addr':row['addr'],'stage':stage,'path':list(error.path),'message':error.message})
save('schema-review.json',{'counts':counts,'issues':issues,'scope':'All saved stage output objects against captured direct tools/list schema. Expected error replies excluded by successful capture; stale client declaration is separate.'})
print('SCHEMA',dict(counts),'issues',len(issues))
