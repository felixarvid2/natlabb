//! Automatisk placering av noder: lagerlayout (routrar överst, switchar under,
//! slutenheter runt sin switch) med barycenter-ordning mot korsande länkar.
//! Oregelbundna grafer med många korsningar får en kraftbaserad placering
//! om den korsar färre länkar. Samma indata ger alltid samma utdata, och
//! inga två noder hamnar över varandra.
//!
//! Alla mått är i ritytans (världens) koordinater; ikonen är 52 enheter.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::model::{NodeId, NodeKind, Topology};

/// Minsta avstånd i sidled mellan två nodcentrum (ikon + etikett får plats).
pub const MIN_DX: f32 = 120.0;
/// Minsta avstånd i höjdled mellan två nodcentrum.
pub const MIN_DY: f32 = 110.0;
/// Avstånd mellan kolumner/rader i lagerlayouten.
const COL: f32 = 140.0;
const ROW: f32 = 130.0;
/// Marginal från ritytans kant till nodens centrum.
pub const MARGIN: f32 = 60.0;

#[derive(Clone, Debug)]
pub struct LayoutOpts {
    /// Ritytans storlek. Layouten radbryts så att den ryms i bredd; i höjd
    /// ryms den om det går utan att noderna kommer närmare än minavstånden.
    pub width: f32,
    pub height: f32,
    /// Behåll positionen för noderna i `pinned`; övriga flyttas undan så att
    /// inget överlappar.
    pub keep_pinned: bool,
    pub pinned: BTreeSet<NodeId>,
}

impl Default for LayoutOpts {
    fn default() -> Self {
        LayoutOpts {
            width: 1600.0,
            height: 1000.0,
            keep_pinned: false,
            pinned: BTreeSet::new(),
        }
    }
}

/// Överlappar två noder på de här positionerna?
pub fn overlaps(a: [f32; 2], b: [f32; 2]) -> bool {
    (a[0] - b[0]).abs() < MIN_DX && (a[1] - b[1]).abs() < MIN_DY
}

/// Placerar alla noder. Returnerar ny position per nod.
pub fn auto_layout(t: &Topology, opts: &LayoutOpts) -> BTreeMap<NodeId, [f32; 2]> {
    let mut out = BTreeMap::new();
    if t.nodes.is_empty() {
        return out;
    }
    let width = if opts.width > 2.0 * MARGIN + COL {
        opts.width
    } else {
        1600.0
    };
    let height = if opts.height > 2.0 * MARGIN {
        opts.height
    } else {
        1000.0
    };
    let avail_w = width - 2.0 * MARGIN;
    let avail_h = height - 2.0 * MARGIN;
    let max_cols = ((avail_w / COL).floor() as usize + 1).max(1);

    let mut ids: Vec<NodeId> = t.nodes.iter().map(|n| n.id).collect();
    ids.sort_unstable();
    ids.dedup();
    let index: BTreeMap<NodeId, usize> = ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let kinds: Vec<NodeKind> = ids
        .iter()
        .map(|id| t.node(*id).map(|n| n.kind).unwrap())
        .collect();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); ids.len()];
    for l in &t.links {
        if let (Some(&a), Some(&b)) = (index.get(&l.a.node), index.get(&l.b.node))
            && a != b
        {
            if !adj[a].contains(&b) {
                adj[a].push(b);
            }
            if !adj[b].contains(&a) {
                adj[b].push(a);
            }
        }
    }
    adj.iter_mut().for_each(|v| v.sort_unstable());

    // Sammanhängande delar, i ordning efter lägsta id.
    let mut comp_of = vec![usize::MAX; ids.len()];
    let mut comps: Vec<Vec<usize>> = Vec::new();
    for s in 0..ids.len() {
        if comp_of[s] != usize::MAX {
            continue;
        }
        let c = comps.len();
        let mut members = vec![s];
        comp_of[s] = c;
        let mut q = VecDeque::from([s]);
        while let Some(u) = q.pop_front() {
            for &v in &adj[u] {
                if comp_of[v] == usize::MAX {
                    comp_of[v] = c;
                    members.push(v);
                    q.push_back(v);
                }
            }
        }
        members.sort_unstable();
        comps.push(members);
    }

    // Varje del för sig, normaliserad så att övre vänstra hörnet är (0, 0).
    struct Placed {
        members: Vec<usize>,
        pos: Vec<[f32; 2]>,
        w: f32,
        h: f32,
    }
    let mut placed: Vec<Placed> = Vec::new();
    for members in comps {
        let mut pos = layered(&members, &adj, &kinds, max_cols);
        if members.len() >= 5 {
            let c_layered = crossings(&members, &adj, &pos);
            if c_layered > 0 {
                let alt = force_directed(&members, &adj);
                let (lo, hi) = bounds(&alt);
                // Kraftlayouten radbryts inte: bara om den ryms i bredd.
                if hi[0] - lo[0] <= avail_w && crossings(&members, &adj, &alt) < c_layered {
                    pos = alt;
                }
            }
        }
        let (min, max) = bounds(&pos);
        for p in pos.iter_mut() {
            p[0] -= min[0];
            p[1] -= min[1];
        }
        placed.push(Placed {
            members,
            pos,
            w: max[0] - min[0],
            h: max[1] - min[1],
        });
    }

    // Delarna sida vid sida, med radbrytning.
    let mut pos_all = vec![[0.0f32; 2]; ids.len()];
    let (mut cx, mut cy, mut shelf_h, mut total_w) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
    let mut origins: Vec<[f32; 2]> = Vec::new();
    for p in &placed {
        if cx > 0.0 && cx + p.w > avail_w {
            cy += shelf_h + ROW;
            cx = 0.0;
            shelf_h = 0.0;
        }
        origins.push([cx, cy]);
        total_w = total_w.max(cx + p.w);
        shelf_h = shelf_h.max(p.h);
        cx += p.w + COL;
    }
    let total_h = cy + shelf_h;
    let off_x = MARGIN + ((avail_w - total_w) / 2.0).max(0.0);
    let off_y = MARGIN + ((avail_h - total_h) / 2.0).max(0.0);
    for (p, o) in placed.iter().zip(&origins) {
        for (k, &m) in p.members.iter().enumerate() {
            pos_all[m] = [p.pos[k][0] + o[0] + off_x, p.pos[k][1] + o[1] + off_y];
        }
    }

    // Fastlåsta noder behåller sin plats.
    let mut fixed = vec![false; ids.len()];
    if opts.keep_pinned {
        for (i, id) in ids.iter().enumerate() {
            if opts.pinned.contains(id) {
                fixed[i] = true;
                pos_all[i] = t.node(*id).map(|n| n.pos).unwrap_or(pos_all[i]);
            }
        }
    }
    resolve_overlaps(
        &mut pos_all,
        &fixed,
        [MARGIN, MARGIN],
        [width - MARGIN, height - MARGIN],
    );

    for (i, id) in ids.iter().enumerate() {
        out.insert(*id, pos_all[i]);
    }
    out
}

/// Hullet runt `points`, utvidgat med `pad` åt alla håll (rundade hörn
/// approximeras med fyrkanter): hörnen i den konvexa polygonen, medurs på skärmen.
pub fn hull(points: &[[f32; 2]], pad: f32) -> Vec<[f32; 2]> {
    let mut pts: Vec<[f32; 2]> = Vec::new();
    for p in points {
        for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (1.0, 1.0), (-1.0, 1.0)] {
            pts.push([p[0] + dx * pad, p[1] + dy * pad]);
        }
    }
    pts.sort_by(|a, b| a[0].total_cmp(&b[0]).then(a[1].total_cmp(&b[1])));
    pts.dedup();
    if pts.len() < 3 {
        return pts;
    }
    let cross =
        |o: [f32; 2], a: [f32; 2], b: [f32; 2]| (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
    let mut lower: Vec<[f32; 2]> = Vec::new();
    for &p in &pts {
        while lower.len() >= 2 && cross(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0.0 {
            lower.pop();
        }
        lower.push(p);
    }
    let mut upper: Vec<[f32; 2]> = Vec::new();
    for &p in pts.iter().rev() {
        while upper.len() >= 2 && cross(upper[upper.len() - 2], upper[upper.len() - 1], p) <= 0.0 {
            upper.pop();
        }
        upper.push(p);
    }
    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower
}

fn bounds(pos: &[[f32; 2]]) -> ([f32; 2], [f32; 2]) {
    let mut min = [f32::MAX; 2];
    let mut max = [f32::MIN; 2];
    for p in pos {
        for k in 0..2 {
            min[k] = min[k].min(p[k]);
            max[k] = max[k].max(p[k]);
        }
    }
    (min, max)
}

// ---------- Lagerlayout ----------

/// Vilken nod BFS startar från (flera routrar = flera startpunkter).
fn roots(members: &[usize], adj: &[Vec<usize>], kinds: &[NodeKind]) -> Vec<usize> {
    let routers: Vec<usize> = members
        .iter()
        .copied()
        .filter(|&m| kinds[m] == NodeKind::Router)
        .collect();
    if !routers.is_empty() {
        return routers;
    }
    // Mest sammankopplade switchen, annars värden, annars noden med flest länkar.
    let best = |pred: &dyn Fn(NodeKind) -> bool| {
        members
            .iter()
            .copied()
            .filter(|&m| pred(kinds[m]))
            .max_by_key(|&m| (adj[m].len(), std::cmp::Reverse(m)))
    };
    let r = best(&|k| k.is_switch())
        .or_else(|| best(&|k| k == NodeKind::Host))
        .or_else(|| best(&|_| true))
        .unwrap();
    vec![r]
}

fn layered(members: &[usize], adj: &[Vec<usize>], kinds: &[NodeKind], max_cols: usize) -> Vec<[f32; 2]> {
    let n = members.len();
    let local: BTreeMap<usize, usize> = members.iter().enumerate().map(|(i, &m)| (m, i)).collect();
    let ladj: Vec<Vec<usize>> = members
        .iter()
        .map(|&m| adj[m].iter().filter_map(|v| local.get(v).copied()).collect())
        .collect();
    let lkinds: Vec<NodeKind> = members.iter().map(|&m| kinds[m]).collect();

    // Lager = avstånd från rötterna; ordningen i BFS ger startordning i lagret.
    let mut rank = vec![usize::MAX; n];
    let mut order: Vec<usize> = Vec::new();
    let mut q = VecDeque::new();
    let root_set = roots(&(0..n).collect::<Vec<_>>(), &ladj, &lkinds);
    for r in root_set {
        rank[r] = 0;
        q.push_back(r);
    }
    while let Some(u) = q.pop_front() {
        order.push(u);
        for &v in &ladj[u] {
            if rank[v] == usize::MAX {
                rank[v] = rank[u] + 1;
                q.push_back(v);
            }
        }
    }
    let depth = rank.iter().copied().max().unwrap_or(0) + 1;
    let mut layers: Vec<Vec<usize>> = vec![Vec::new(); depth];
    for &u in &order {
        layers[rank[u]].push(u);
    }

    // Barycenter-svep ned och upp; behåll bästa ordningen.
    let mut best = layers.clone();
    let mut best_c = layer_crossings(&best, &rank, &ladj);
    let mut cur = layers;
    for it in 0..16 {
        let down = it % 2 == 0;
        let range: Vec<usize> = if down {
            (1..depth).collect()
        } else {
            (0..depth.saturating_sub(1)).rev().collect()
        };
        for r in range {
            let posn = positions(&cur);
            let len_of = |l: usize| cur[l].len().max(1) as f32;
            let mut keyed: Vec<(f32, usize, usize)> = Vec::new();
            for (i, &u) in cur[r].iter().enumerate() {
                let nb: Vec<f32> = ladj[u]
                    .iter()
                    .filter(|&&v| if down { rank[v] < r } else { rank[v] > r })
                    .map(|&v| (posn[v] as f32 + 0.5) / len_of(rank[v]))
                    .collect();
                let own = (i as f32 + 0.5) / len_of(r);
                let b = if nb.is_empty() {
                    own
                } else {
                    nb.iter().sum::<f32>() / nb.len() as f32
                };
                keyed.push((b, i, u));
            }
            keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            cur[r] = keyed.into_iter().map(|k| k.2).collect();
        }
        let c = layer_crossings(&cur, &rank, &ladj);
        if c < best_c {
            best_c = c;
            best = cur.clone();
        }
    }

    // Lång rad delas i flera rader så att den ryms i bredd.
    let mut rows: Vec<Vec<usize>> = Vec::new();
    for l in &best {
        for chunk in l.chunks(max_cols) {
            rows.push(chunk.to_vec());
        }
    }
    let mut row_of = vec![0usize; n];
    for (r, row) in rows.iter().enumerate() {
        for &u in row {
            row_of[u] = r;
        }
    }

    // x: börja centrerat, dra sedan varje nod mot sina grannars snitt med
    // bevarad ordning och minsta avstånd (isotonisk regression per rad).
    let mut x = vec![0.0f32; n];
    for row in &rows {
        for (i, &u) in row.iter().enumerate() {
            x[u] = (i as f32 - (row.len() as f32 - 1.0) / 2.0) * COL;
        }
    }
    for it in 0..10 {
        let idx: Vec<usize> = if it % 2 == 0 {
            (0..rows.len()).collect()
        } else {
            (0..rows.len()).rev().collect()
        };
        for r in idx {
            let row = &rows[r];
            let want: Vec<f32> = row
                .iter()
                .map(|&u| {
                    let nb: Vec<f32> = ladj[u]
                        .iter()
                        .filter(|&&v| row_of[v] != r)
                        .map(|&v| x[v])
                        .collect();
                    if nb.is_empty() {
                        x[u]
                    } else {
                        nb.iter().sum::<f32>() / nb.len() as f32
                    }
                })
                .collect();
            let fit = spaced_fit(&want, COL);
            for (&u, v) in row.iter().zip(fit) {
                x[u] = v;
            }
        }
    }
    (0..n).map(|u| [x[u], row_of[u] as f32 * ROW]).collect()
}

/// Närmaste (minsta kvadrat) positioner med minst `gap` mellan grannar i ordning.
fn spaced_fit(want: &[f32], gap: f32) -> Vec<f32> {
    // Pool adjacent violators på y_i = want_i - i*gap (ska bli icke-avtagande).
    let mut blocks: Vec<(f32, usize)> = Vec::new(); // (medelvärde, antal)
    for (i, w) in want.iter().enumerate() {
        blocks.push((w - i as f32 * gap, 1));
        while blocks.len() >= 2 && blocks[blocks.len() - 2].0 > blocks[blocks.len() - 1].0 {
            let (m2, c2) = blocks.pop().unwrap();
            let (m1, c1) = blocks.pop().unwrap();
            let c = c1 + c2;
            blocks.push(((m1 * c1 as f32 + m2 * c2 as f32) / c as f32, c));
        }
    }
    let mut out = Vec::with_capacity(want.len());
    for (m, c) in blocks {
        for _ in 0..c {
            let i = out.len();
            out.push(m + i as f32 * gap);
        }
    }
    out
}

fn positions(layers: &[Vec<usize>]) -> Vec<usize> {
    let n = layers.iter().map(|l| l.len()).sum::<usize>();
    let mut p = vec![0; n];
    for l in layers {
        for (i, &u) in l.iter().enumerate() {
            p[u] = i;
        }
    }
    p
}

/// Antal korsningar mellan närliggande lager.
fn layer_crossings(layers: &[Vec<usize>], rank: &[usize], adj: &[Vec<usize>]) -> usize {
    let posn = positions(layers);
    let mut total = 0;
    for (r, layer) in layers.iter().enumerate() {
        let mut edges: Vec<(usize, usize)> = Vec::new();
        for &u in layer {
            for &v in &adj[u] {
                if rank[v] == r + 1 {
                    edges.push((posn[u], posn[v]));
                }
            }
        }
        for i in 0..edges.len() {
            for j in i + 1..edges.len() {
                let (a, b) = (edges[i], edges[j]);
                if (a.0 < b.0 && a.1 > b.1) || (a.0 > b.0 && a.1 < b.1) {
                    total += 1;
                }
            }
        }
    }
    total
}

// ---------- Kraftbaserad placering ----------

fn force_directed(members: &[usize], adj: &[Vec<usize>]) -> Vec<[f32; 2]> {
    let n = members.len();
    let local: BTreeMap<usize, usize> = members.iter().enumerate().map(|(i, &m)| (m, i)).collect();
    let edges: Vec<(usize, usize)> = members
        .iter()
        .enumerate()
        .flat_map(|(i, &m)| {
            adj[m]
                .iter()
                .filter_map(|v| local.get(v).map(|&j| (i, j)))
                .collect::<Vec<_>>()
        })
        .filter(|(i, j)| i < j)
        .collect();
    let k = COL;
    let r0 = k * (n as f32).sqrt();
    let mut p: Vec<[f32; 2]> = (0..n)
        .map(|i| {
            let a = i as f32 / n as f32 * std::f32::consts::TAU;
            [r0 * a.cos(), r0 * a.sin()]
        })
        .collect();
    let iters = 300;
    for it in 0..iters {
        let temp = r0 * 0.2 * (1.0 - it as f32 / iters as f32) + 1.0;
        let mut disp = vec![[0.0f32; 2]; n];
        for i in 0..n {
            for j in i + 1..n {
                let (mut dx, mut dy) = (p[i][0] - p[j][0], p[i][1] - p[j][1]);
                if dx == 0.0 && dy == 0.0 {
                    dx = 0.01 * (i as f32 + 1.0);
                    dy = 0.01 * (j as f32 + 1.0);
                }
                let d = (dx * dx + dy * dy).sqrt().max(0.01);
                let f = k * k / d;
                disp[i][0] += dx / d * f;
                disp[i][1] += dy / d * f;
                disp[j][0] -= dx / d * f;
                disp[j][1] -= dy / d * f;
            }
        }
        for &(i, j) in &edges {
            let (dx, dy) = (p[i][0] - p[j][0], p[i][1] - p[j][1]);
            let d = (dx * dx + dy * dy).sqrt().max(0.01);
            let f = d * d / k;
            disp[i][0] -= dx / d * f;
            disp[i][1] -= dy / d * f;
            disp[j][0] += dx / d * f;
            disp[j][1] += dy / d * f;
        }
        for i in 0..n {
            let d = (disp[i][0] * disp[i][0] + disp[i][1] * disp[i][1])
                .sqrt()
                .max(0.01);
            let s = d.min(temp) / d;
            p[i][0] += disp[i][0] * s;
            p[i][1] += disp[i][1] * s;
        }
    }
    // Skala så att inga noder är närmare än minavstånden (med lite luft).
    let mut worst = f32::MAX;
    for i in 0..n {
        for j in i + 1..n {
            let sep = ((p[i][0] - p[j][0]).abs() / MIN_DX).max((p[i][1] - p[j][1]).abs() / MIN_DY);
            worst = worst.min(sep);
        }
    }
    if n > 1 {
        let s = if worst < 1e-3 {
            10.0
        } else {
            (1.15 / worst).max(1.0)
        };
        p.iter_mut().for_each(|q| {
            q[0] *= s;
            q[1] *= s;
        });
    }
    p
}

/// Antal par av länkar som korsar varandra (utan gemensam ände) i `pos`.
fn crossings(members: &[usize], adj: &[Vec<usize>], pos: &[[f32; 2]]) -> usize {
    let local: BTreeMap<usize, usize> = members.iter().enumerate().map(|(i, &m)| (m, i)).collect();
    let edges: Vec<(usize, usize)> = members
        .iter()
        .enumerate()
        .flat_map(|(i, &m)| {
            adj[m]
                .iter()
                .filter_map(|v| local.get(v).map(|&j| (i, j)))
                .collect::<Vec<_>>()
        })
        .filter(|(i, j)| i < j)
        .collect();
    let orient =
        |a: [f32; 2], b: [f32; 2], c: [f32; 2]| (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]);
    let mut total = 0;
    for x in 0..edges.len() {
        for y in x + 1..edges.len() {
            let ((a, b), (c, d)) = (edges[x], edges[y]);
            if a == c || a == d || b == c || b == d {
                continue;
            }
            let (o1, o2) = (orient(pos[a], pos[b], pos[c]), orient(pos[a], pos[b], pos[d]));
            let (o3, o4) = (orient(pos[c], pos[d], pos[a]), orient(pos[c], pos[d], pos[b]));
            if o1 * o2 < 0.0 && o3 * o4 < 0.0 {
                total += 1;
            }
        }
    }
    total
}

// ---------- Överlapp ----------

/// Flyttar noder som ligger över andra till närmaste lediga plats (spiral
/// runt den gamla). `fixed`-noder flyttas aldrig. Föredrar platser inom
/// `lo`..`hi`.
fn resolve_overlaps(pos: &mut [[f32; 2]], fixed: &[bool], lo: [f32; 2], hi: [f32; 2]) {
    let n = pos.len();
    let mut settled: Vec<usize> = (0..n).filter(|&i| fixed[i]).collect();
    for i in 0..n {
        if fixed[i] {
            continue;
        }
        let inside = |p: [f32; 2]| p[0] >= lo[0] && p[0] <= hi[0] && p[1] >= lo[1] && p[1] <= hi[1];
        let free = |p: [f32; 2], settled: &[usize]| settled.iter().all(|&j| !overlaps(p, pos[j]));
        let start = pos[i];
        if !free(start, &settled) {
            let want_inside = inside(start);
            let mut found = None;
            'rings: for r in 1i32..400 {
                for dy in -r..=r {
                    for dx in -r..=r {
                        if dx.abs().max(dy.abs()) != r {
                            continue;
                        }
                        let c = [start[0] + dx as f32 * MIN_DX, start[1] + dy as f32 * MIN_DY];
                        if want_inside && r < 40 && !inside(c) {
                            continue;
                        }
                        if free(c, &settled) {
                            found = Some(c);
                            break 'rings;
                        }
                    }
                }
            }
            if let Some(c) = found {
                pos[i] = c;
            }
        }
        settled.push(i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates;

    fn check_no_overlap(map: &BTreeMap<NodeId, [f32; 2]>) {
        let v: Vec<_> = map.iter().collect();
        for i in 0..v.len() {
            for j in i + 1..v.len() {
                assert!(
                    !overlaps(*v[i].1, *v[j].1),
                    "noderna {} och {} överlappar",
                    v[i].0,
                    v[j].0
                );
            }
        }
    }

    fn check_bounds(map: &BTreeMap<NodeId, [f32; 2]>, o: &LayoutOpts) {
        for (id, p) in map {
            assert!(
                p[0] >= MARGIN - 0.01 && p[0] <= o.width - MARGIN + 0.01,
                "nod {id} utanför i x: {p:?}"
            );
            assert!(
                p[1] >= MARGIN - 0.01 && p[1] <= o.height - MARGIN + 0.01,
                "nod {id} utanför i y: {p:?}"
            );
        }
    }

    #[test]
    fn mallar_utan_overlapp_och_inom_ytan() {
        let o = LayoutOpts::default();
        for tpl in templates::all() {
            let t = (tpl.build)();
            let m = auto_layout(&t, &o);
            assert_eq!(m.len(), t.nodes.len(), "{}", tpl.id);
            check_no_overlap(&m);
            check_bounds(&m, &o);
        }
    }

    #[test]
    fn deterministisk() {
        for tpl in templates::all() {
            let t = (tpl.build)();
            let o = LayoutOpts::default();
            assert_eq!(auto_layout(&t, &o), auto_layout(&t, &o), "{}", tpl.id);
        }
    }

    #[test]
    fn routrar_ovanfor_switchar_ovanfor_datorer() {
        let t = (templates::all()
            .into_iter()
            .find(|t| t.id == "01b")
            .unwrap()
            .build)();
        let m = auto_layout(&t, &LayoutOpts::default());
        let y = |name: &str| m[&t.nodes.iter().find(|n| n.name == name).unwrap().id][1];
        assert!(y("r") < y("sw0"));
        assert!(y("sw0") < y("fil"));
    }

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) as usize) % n
        }
    }

    fn random_topo(rng: &mut Lcg) -> Topology {
        let mut t = Topology::default();
        let n = 1 + rng.next(45);
        let mut ids = Vec::new();
        for _ in 0..n {
            let k = NodeKind::ALL[rng.next(NodeKind::ALL.len())];
            // Slumpade, ibland identiska, startpositioner.
            ids.push(t.add_node(k, [rng.next(3) as f32 * 10.0, rng.next(3) as f32 * 10.0]));
        }
        let m = rng.next(n * 2 + 1);
        for _ in 0..m {
            let (a, b) = (ids[rng.next(n)], ids[rng.next(n)]);
            if a != b {
                t.add_link(a, b);
            }
        }
        t
    }

    #[test]
    fn slumpgrafer_utan_overlapp() {
        let mut rng = Lcg(42);
        let o = LayoutOpts {
            width: 3000.0,
            height: 4000.0,
            ..Default::default()
        };
        for _ in 0..60 {
            let t = random_topo(&mut rng);
            let m = auto_layout(&t, &o);
            assert_eq!(m.len(), t.nodes.len());
            check_no_overlap(&m);
            assert_eq!(m, auto_layout(&t, &o));
            for p in m.values() {
                assert!(p[0] >= MARGIN - 0.01 && p[0] <= o.width - MARGIN + 0.01, "{p:?}");
            }
        }
    }

    #[test]
    fn smal_yta_radbryts() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        for _ in 0..12 {
            let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
            t.add_link(sw, pc);
        }
        let o = LayoutOpts {
            width: 700.0,
            height: 1200.0,
            ..Default::default()
        };
        let m = auto_layout(&t, &o);
        check_no_overlap(&m);
        check_bounds(&m, &o);
    }

    #[test]
    fn fastlasta_noder_ligger_kvar() {
        let mut t = (templates::all().into_iter().next().unwrap().build)();
        let id = t.nodes[0].id;
        t.node_mut(id).unwrap().pos = [300.0, 300.0];
        let mut pinned = BTreeSet::new();
        pinned.insert(id);
        let o = LayoutOpts {
            keep_pinned: true,
            pinned,
            ..Default::default()
        };
        let m = auto_layout(&t, &o);
        assert_eq!(m[&id], [300.0, 300.0]);
        check_no_overlap(&m);
    }

    #[test]
    fn tom_och_ensam() {
        assert!(auto_layout(&Topology::default(), &LayoutOpts::default()).is_empty());
        let mut t = Topology::default();
        t.add_node(NodeKind::Pc, [0.0, 0.0]);
        assert_eq!(auto_layout(&t, &LayoutOpts::default()).len(), 1);
    }

    #[test]
    fn tvaser_i_ring_korsar_inte_efter_kraftlayout() {
        // Ett hjul av routrar: oregelbundet, ska inte ge överlapp.
        let mut t = Topology::default();
        let ids: Vec<_> = (0..8).map(|_| t.add_node(NodeKind::Router, [0.0, 0.0])).collect();
        for i in 0..8 {
            t.add_link(ids[i], ids[(i + 1) % 8]);
            t.add_link(ids[i], ids[(i + 3) % 8]);
        }
        let m = auto_layout(&t, &LayoutOpts::default());
        check_no_overlap(&m);
    }

    #[test]
    fn hull_omsluter_punkterna() {
        let h = hull(&[[0.0, 0.0], [100.0, 0.0], [50.0, 80.0]], 10.0);
        assert!(h.len() >= 3);
        let (min, max) = bounds(&h);
        assert_eq!(min, [-10.0, -10.0]);
        assert_eq!(max, [110.0, 90.0]);
    }
}
