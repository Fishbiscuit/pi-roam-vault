# Limit dependency searches to a number of hops

NetworkX users can request all predecessors or successors, but dependency tools often need only the first two or three layers. Add an optional keyword-only depth_limit to nx.ancestors and nx.descendants. A nonnegative integer limits the number of unweighted edges traversed in the appropriate direction. Exclude the source even in cycles. Zero returns an empty set for valid sources. Retain the usual missing-node error. None and omission keep the current behavior. Reject negative integers with ValueError and booleans or non-integers with TypeError. Keep traversal bounded. Update the public docstrings and examples. Limit changes to networkx/algorithms/dag.py.

The focused regression command is python3 -I -B tests/test_project.py.
