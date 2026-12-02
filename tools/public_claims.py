"""Classify public claim bases without build or repository-history dependencies."""

def claim_tag(claim):
    kind=claim['kind']
    if kind=='definition':return None
    if 'pending' in kind or kind=='policy':return 'P'
    if kind in ('stated_decision','secondary'):return 'S'
    if kind=='primary_source':return 'V'
    if kind in ('evidence','executed'):return 'X'
    raise ValueError('Unclassified claim basis: '+kind)


def validate_claim_tag(claim,tag):
    if tag!=claim_tag(claim):raise ValueError('Claim tag contradicts trace basis: '+claim['id'])
