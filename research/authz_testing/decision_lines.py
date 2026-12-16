"""List the source lines of the gate's decision code, so only those are mutated."""
import re,sys

F={'py':('src/scyvera/enforcer.py',[r'def (_same_action|_qualified_identifiers|_is_qualified_identifier|_identifier_key|_irreversible_tokens|_contains_irreversible_phrase|_check_gate|_record_guardrail_attempt|_enforce_guardrails|_is_action_declared|_permission_actions|_side_effect_identifiers|_matching_side_effect_declarations|_side_effect_actions|_is_action_irreversible|_approval_targets|_required_approval_ids|approve)\b']),
'ts':('runtimes/ts/src/enforcer.ts',[r'(^function |^  (private |static )?)(sameAction|identifierKey|isQualifiedIdentifier|qualifiedIdentifiers|irreversibleTokens|containsIrreversiblePhrase|enforce|approve|isActionDeclared|permissionActions|sideEffectIdentifiers|sideEffectActions|matchingSideEffectDeclarations|isActionIrreversible|approvalTargets|requiredApprovalIds|recordGuardrailAttempt|enforceGuardrails)\(']),
'rs':('runtimes/rs/src/enforcer.rs',[r'fn (same_action|identifier_key|is_qualified_identifier|qualified_identifiers|irreversible_tokens|contains_irreversible_phrase|enforce|approve|is_action_declared|permission_actions|side_effect_identifiers|side_effect_actions|matching_side_effect_declarations|is_action_irreversible|approval_targets|insert_approval_targets|required_approval_ids|record_guardrail_attempt|enforce_guardrails)\b'])}
for k,(p,rx) in F.items():
    L=open(p).read().split('\n'); out=[]; found=[]; i=0
    while i<len(L):
        m=re.search(rx[0],L[i])
        if m:
            ind=len(L[i])-len(L[i].lstrip()); found.append(m.groups()[-1]); j=i+1
            if k=='py':
                while j<len(L) and (not L[j].strip() or len(L[j])-len(L[j].lstrip())>ind or L[j].strip().startswith(')')): j+=1
                doc=False
                for n in range(i+1,j):
                    q=L[n].count('"""')
                    if q or doc: doc=doc^(q==1); continue
                    if L[n].strip() and not L[n].strip().startswith('#'): out.append(n+1)
            else:
                while L[j]!=' '*ind+'}': j+=1
                out+=[n+1 for n in range(i+1,j) if L[n].strip() and not L[n].strip().startswith(('//','*','/*'))]
            i=j
        else: i+=1
    open(f'{sys.argv[1]}/{k}.lines','w').write('\n'.join(map(str,out))+'\n'); print(k,len(found),'functions',len(out),'lines', found)
