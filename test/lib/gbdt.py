"""Gradient-boosted trees for `test/run train` (LightGBM), run by test/lib/ml.js.

python -I gbdt.py JOB_DIR

JOB_DIR holds job.json, naming the directory with every feature row (each
file followed by its units) as a sparse binary matrix, a label and a weight
per row, and per model the rows it trains on and the rows it scores. Each
model is trained on its rows with their weights, scaled so that both classes
weigh the same, its leaf values rounded to the int16 grid that ml-model.json
stores, its rows scored with the rounded trees (so the scores are the
shipped model's), and again with only the first n of them for each n in
params.checkpoints, and the model written in ml-model.json's form.

Nodes are numbered in preorder, so a child always comes after its parent;
each holds a feature bit and the child for the bit unset and set, and a
child at or above LEAF is leaf (child - LEAF).
"""
import json
import os
import sys
import time

import numpy as np
import scipy.sparse as sp
import lightgbm as lgb

LEAF = 0x80
QMAX = 32767
MAX_BUCKETS = 0x1000  # a node holds its feature bit in three hex digits


def read(job_dir, name, dtype):
    return np.fromfile(os.path.join(job_dir, name), dtype=dtype)


def branch(node, x):
    """The child that LightGBM's split sends feature value x (0 or 1) to"""
    if node['decision_type'] != '<=':
        raise ValueError('unexpected split ' + node['decision_type'])
    if node.get('missing_type') == 'Zero' and x == 0:
        return node['left_child'] if node['default_left'] else node['right_child']
    return node['left_child'] if x <= node['threshold'] else node['right_child']


def rounded(booster):
    """Round every leaf to a multiple of one scale (int16), in the booster too; returns the scale"""
    dump = booster.dump_model()['tree_info']
    leaves = []

    def walk(t, node):
        if 'leaf_value' in node:
            leaves.append((t, node.get('leaf_index', 0), node['leaf_value']))
        else:
            walk(t, node['left_child'])
            walk(t, node['right_child'])
    for t, tree in enumerate(dump):
        walk(t, tree['tree_structure'])
    scale = max(abs(v) for _, _, v in leaves) / QMAX or 1.0
    for t, leaf, v in leaves:
        booster.set_leaf_output(t, leaf, round(v / scale) * scale)
    return scale


def export(booster, scale):
    """The trees as ml-model.json stores them: shape, nodes and leaves as hex"""
    shape, nodes, leaves = [], [], []
    for tree in booster.dump_model()['tree_info']:
        root = tree['tree_structure']
        internal, leaf_list = [], []

        def number(node):
            if 'leaf_value' in node:
                leaf_list.append(node)
                return LEAF + len(leaf_list) - 1
            at = len(internal)
            internal.append(None)
            unset, bit_set = number(branch(node, 0)), number(branch(node, 1))
            if unset == bit_set:
                raise ValueError('split sends both values the same way')
            internal[at] = (node['split_feature'], unset, bit_set)
            return at
        number(root)
        if len(leaf_list) > LEAF:
            raise ValueError('more than %d leaves in a tree' % LEAF)
        shape.append('%02x' % len(leaf_list))
        nodes.extend('%03x%02x%02x' % n for n in internal)
        leaves.extend('%04x' % (round(node['leaf_value'] / scale) & 0xffff) for node in leaf_list)
    return {'trees': len(shape), 'scale': scale, 'shape': ''.join(shape), 'nodes': ''.join(nodes), 'leaves': ''.join(leaves)}


def main(job_dir):
    job = json.load(open(os.path.join(job_dir, 'job.json')))
    indptr = read(job['rows'], 'indptr.u32', np.uint32).astype(np.int64)
    indices = read(job['rows'], 'indices.u16', np.uint16).astype(np.int32)
    label = read(job['rows'], 'label.u8', np.uint8)
    weight = read(job['rows'], 'weight.f32', np.float32).astype(np.float64)
    p = job['params']
    if p['buckets'] > MAX_BUCKETS:
        raise ValueError('more buckets than a node can name')
    X = sp.csr_matrix((np.ones(len(indices), dtype=np.float32), indices, indptr), shape=(len(indptr) - 1, p['buckets']))
    t0 = time.time()
    for i, s in enumerate(job['sets']):
        train = read(job_dir, 'set-%d.train.u32' % i, np.uint32).astype(np.int64)
        score = read(job_dir, 'set-%d.score.u32' % i, np.uint32).astype(np.int64)
        y, w = label[train], weight[train]
        pos = int(y.sum())
        w = np.where(y == 1, w * (len(y) / (2 * w[y == 1].sum())), w * (len(y) / (2 * w[y == 0].sum())))
        params = {
            'objective': 'binary', 'learning_rate': p['lr'], 'num_leaves': p['leaves'], 'min_data_in_leaf': p['min_leaf'],
            'feature_fraction': p['colsample'], 'bagging_fraction': p['subsample'], 'bagging_freq': 1, 'lambda_l2': p['l2'],
            'seed': s['seed'], 'deterministic': True, 'force_col_wise': True, 'num_threads': job['threads'], 'verbose': -1,
        }
        booster = lgb.train(params, lgb.Dataset(X[train], label=y, weight=w), num_boost_round=p['trees'])
        scale = rounded(booster)
        model = export(booster, scale)
        logits = booster.predict(X[score], raw_score=True, num_threads=job['threads']) if len(score) else np.zeros(0)
        logits.astype(np.float64).tofile(os.path.join(job_dir, 'set-%d.score.f64' % i))
        for n in p.get('checkpoints', []):
            first = booster.predict(X[score], raw_score=True, num_iteration=n, num_threads=job['threads']) if len(score) else np.zeros(0)
            first.astype(np.float64).tofile(os.path.join(job_dir, 'set-%d.score-%d.f64' % (i, n)))
        with open(os.path.join(job_dir, 'set-%d.model.json' % i), 'w') as f:
            json.dump(model, f)
        print('%s: %d rows (%d shells), %d trees, %d scored, %.0fs' % (s['name'], len(y), pos, model['trees'], len(score), time.time() - t0), flush=True)


if __name__ == '__main__':
    main(sys.argv[1])
