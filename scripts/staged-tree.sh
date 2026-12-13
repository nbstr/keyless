# Gating the index rather than the checkout. Sourced, never executed.
#
# One caller: scripts/verify.sh, on `--staged`, which is the form the pre-commit
# hook runs. It reports through scripts/lib.sh -- `fail`, `GATE_LOG_DIR`, the
# colours -- so lib.sh has to be sourced first. Sourced alone, this would define
# a function that dies on its first error path, at the moment it finally has
# something to say, so refuse at source time instead.
if ! declare -F fail > /dev/null 2>&1; then
  echo "scripts/staged-tree.sh reports through scripts/lib.sh; source that first." >&2
  return 1 2> /dev/null || exit 1
fi

# Where this file and its helper live, resolved once: the functions below run
# from whatever directory the caller is standing in.
GATE_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---------------------------------------------------------------------------
# gate_staged_tree -- run the gate over what the commit will contain
# ---------------------------------------------------------------------------
#
# A pre-commit gate that reads the checkout is gating the wrong tree. `git add
# -p` stages half a file and leaves the other half in the working tree, where
# the compiler can still see it: the checkout builds, the gate is green, and
# the commit that lands is missing the half that made it build. The subject of
# a pre-commit gate is the index, and only the index.
#
# WHY NOT `git stash --keep-index`, which is the obvious way to do this:
#
#   It takes the developer's unstaged work OUT of the checkout for the minutes
#   the gate runs, and every way that run can end badly leaves that work in a
#   stash entry they did not make and will not think to look for -- a failing
#   step, a ^C, a SIGKILL, a machine that loses power mid-write. A trap covers
#   the first two and cannot cover the last two, and the ones it cannot cover
#   are the expensive ones. Nothing here writes to the checkout at all.
#   `git write-tree` NAMES the tree the index already describes, and the copy
#   is materialised somewhere else. Kill this function at any point, in any
#   way, and the developer's files are where they were, because nothing ever
#   moved them.
#
# WHY A LINKED WORKTREE, and not `git archive` into a scratch directory:
#
#   Because fifteen of the tests need a repository. `tests/publication.rs` and
#   `tests/session_coordinate.rs` ask git for the corpus they scan and FAIL
#   rather than skip when there is none -- deliberately, since a walk that read
#   nothing and a clean history are the same empty result. An extract has no
#   `.git`, so gating one runs the suite with those fifteen red; that is the
#   mistake the deleted workflows made, and scripts/verify-all.sh clones rather
#   than extracts for the same reason. A linked worktree shares the object
#   database and the refs, so those cases run -- against the staged tree, and
#   against a history that already contains it.
#
# WHERE THE COPY LIVES: one per worktree, inside that worktree's own git
# directory -- `.git/keyless-staged-gate` for the main checkout,
# `.git/worktrees/<name>/keyless-staged-gate` for a linked one.
#
#   Keyed by the worktree because the worktree is the unit that commits. Lanes
#   working in separate worktrees of one clone gate in parallel, each in its own
#   copy under its own lock, and the only thing bounding how many run at once is
#   the queue every heavy step already goes through. One copy per CLONE made
#   every lane's commit wait for every other lane's: measured on 2026-12-12 with
#   five lanes, roughly 25 minutes per commit, plus a refused attempt each time
#   two were admitted together (#137).
#
#   Inside the worktree's git directory because that directory is the one thing
#   git deletes when the worktree goes. `git worktree remove`, and `git worktree
#   prune` after a plain `rm -rf`, both take `.git/worktrees/<name>` and
#   everything in it, so a removed lane's copy and its build cache go with it
#   and nothing has to remember to collect them. The copy's own registration is
#   then a worktree whose directory is gone, which the prune below clears.
#
# The tree and its build cache are kept between runs. Rebuilding every
# dependency on every commit is what gets a gate bypassed, and checking out a
# commit rewrites only the files that actually differ, so cargo rebuilds what
# changed and nothing else. Both are disposable: the tree is a checkout of a
# scaffold commit, the cache is an ordinary cargo target directory of the same
# order of size as the one in the checkout, and deleting either costs one
# slower run.
#
# The build cache is per copy, never shared between copies. Cargo takes an
# exclusive lock on a target directory for the whole build, so two copies
# sharing one build one at a time -- the serialisation this layout exists to
# remove. Measured numbers are in docs/guide/development.md.
#
# debt: a new worktree's first gate builds its cache cold (33 s and 1.7 GB for
#       `cargo build --all-targets`, measured 2026-12-13), and each live
#       worktree holds one cache until it is removed. Seeding from a sibling's
#       cache with a copy-on-write clone would skip the cold build, but needs
#       cargo's own locks held across the copy to avoid cloning a half-written
#       cache. Upgrade trigger: a cold first gate past 5 minutes, or gate caches
#       together past 100 GB.
#
# The copy is checked out DETACHED, on a commit no ref points at, and is never
# a ref itself. tests/publication.rs walks the published refs and its own HEAD,
# never another worktree's HEAD, so one lane's staged and unpublished tree can
# no longer fail another lane's history scan (#134).

# GATE_WAIT_SECS -- how long a second gate in the SAME worktree waits for the
# first before giving up. The queue's ceiling on a gate job is 45 minutes, so a
# holder still running past that is not a gate making progress.
GATE_WAIT_SECS="${KEYLESS_GATE_WAIT_SECS:-2700}"

# take_gate_lock <gate dir> -- hold the copy's lock on fd 9 for the rest of the
# calling shell, waiting for it rather than refusing.
#
# Two gates in one worktree -- a commit and a `verify.sh --staged` by hand --
# would each check out over the other's source tree mid-build, and the answer
# that came back would be about neither tree. So the second WAITS, says whose
# turn it is, and gives up only at the bound. Refusing instead cost a whole
# queue cycle per collision and was the commonest way a commit failed (#137).
# scripts/gate_lock.py says why the lock is `flock` and not a pid file.
take_gate_lock() {
  local gate="$1"
  local helper="$GATE_SCRIPTS_DIR/gate_lock.py"
  exec 9>> "$gate/lock" || { fail "could not open $gate/lock"; return 1; }
  python3 -I "$helper" try
  local code=$?
  if [ "$code" -eq 1 ]; then
    local holder; holder=$(cat "$gate/holder" 2> /dev/null)
    printf '  %swaiting for gate held by pid %s (%s), up to %ss%s\n' \
      "$DIM" "${holder:-unknown}" "$gate" "$GATE_WAIT_SECS" "$OFF"
    python3 -I "$helper" wait "$GATE_WAIT_SECS"
    code=$?
    if [ "$code" -eq 2 ]; then
      holder=$(cat "$gate/holder" 2> /dev/null)
      fail "the gate in this worktree was still held by pid ${holder:-unknown} after ${GATE_WAIT_SECS}s, so nothing was gated"
      return 1
    fi
  fi
  if [ "$code" -ne 0 ]; then
    fail "could not take the gate lock on $gate/lock (gate_lock.py exit $code)"
    return 1
  fi
  echo $$ > "$gate/holder"
}

# retire_legacy_gate <common git dir> -- remove the one-per-clone copy that
# predates per-worktree copies, once nothing has used it for a week.
#
# A branch cut before the per-worktree layout still carries the old script and
# still gates in `<common>/keyless-gate`, so the old copy is live for as long as
# such a branch is. Its last use is the mtime of its HEAD, which every gate run
# rewrites. Retired under the old script's own lock: an old gate that starts
# meanwhile refuses for one cycle, as it would have behind any other gate, and
# never finds its tree deleted under it.
LEGACY_IDLE_DAYS=7
retire_legacy_gate() {
  local legacy="$1/keyless-gate"
  [ -d "$legacy" ] || return 0
  # No HEAD to read is no evidence of use: a copy that never finished being
  # made, or a build cache whose tree is already gone.
  local head=""
  if [ -d "$legacy/tree" ]; then
    head="$(git -C "$legacy/tree" rev-parse --absolute-git-dir 2> /dev/null)/HEAD"
  fi
  legacy_idle() {
    [ ! -e "$head" ] || [ -n "$(find "$head" -mtime +"$LEGACY_IDLE_DAYS" 2> /dev/null)" ]
  }
  legacy_idle || return 0
  # A lock whose holder is dead and which nobody has touched for as long is
  # what a killed old gate leaves behind. Moved aside by rename, which is
  # atomic, so a second retirer or an old gate reclaiming it cannot both win.
  if [ -d "$legacy/lock" ]; then
    local holder; holder=$(cat "$legacy/lock/pid" 2> /dev/null)
    if [ -n "$holder" ] && kill -0 "$holder" 2> /dev/null; then return 0; fi
    [ -n "$(find "$legacy/lock" -maxdepth 0 -mtime +"$LEGACY_IDLE_DAYS" 2> /dev/null)" ] || return 0
    mv "$legacy/lock" "$legacy/lock.stale.$$" 2> /dev/null || return 0
    rm -rf "$legacy/lock.stale.$$"
  fi
  mkdir "$legacy/lock" 2> /dev/null || return 0
  echo $$ > "$legacy/lock/pid"
  if legacy_idle; then
    printf '  %sretiring the one-per-clone gate copy, idle %s days: %s%s\n' \
      "$DIM" "$LEGACY_IDLE_DAYS" "$legacy" "$OFF"
    [ -d "$legacy/tree" ] && git worktree remove --force "$legacy/tree" > /dev/null 2>&1
    rm -rf "$legacy/tree" "$legacy/target"
  fi
  rm -f "$legacy/lock/pid"
  rmdir "$legacy/lock" 2> /dev/null
  rmdir "$legacy" 2> /dev/null
  return 0
}

gate_staged_tree() {
  local root="$PWD"

  # The tree the commit would carry. `git write-tree` reads GIT_INDEX_FILE,
  # which git sets for `git commit -a` and for `git commit -- <paths>`: both
  # build a temporary index and hand it to the hook, and reading the
  # repository's own index instead would gate a tree neither is about to write.
  local tree
  tree=$(git write-tree) || {
    fail "git write-tree could not name the staged tree, so there is nothing to gate"
    return 1
  }

  # Everything after this line runs git somewhere ELSE, and a hook's
  # environment carries GIT_DIR and GIT_INDEX_FILE pointing here. Inherited,
  # they aim a worktree checkout -- and the suite's own `git ls-files` calls --
  # straight back at the checkout this function exists to stop reading, and
  # GIT_INDEX_FILE aims a WRITE at the temporary index git is about to commit
  # from. Unset the whole family. Which variables are in it is git's to change,
  # so match the prefix rather than keeping a list that goes stale.
  local var
  for var in $(compgen -e); do
    case "$var" in GIT_*) unset "$var" ;; esac
  done

  local common own
  common=$(git rev-parse --git-common-dir) && own=$(git rev-parse --absolute-git-dir) || {
    fail "git rev-parse could not name this worktree's git directory, so there is nowhere to put the copy"
    return 1
  }
  case "$common" in /*) ;; *) common="$root/$common" ;; esac

  local gate="$own/keyless-staged-gate"
  local work="$gate/tree"
  local log="$GATE_LOG_DIR/staged-tree.log"

  mkdir -p "$gate" || { fail "could not create $gate"; return 1; }
  take_gate_lock "$gate" || return 1

  # The registrations of copies whose worktree has been removed. Only entries
  # whose directory is already gone are touched.
  git worktree prune > /dev/null 2>&1
  retire_legacy_gate "$common"

  # A real commit object, because the suite reads history and a tree alone
  # cannot be checked out. The identity is fixed here rather than read from the
  # developer's configuration: this object is scaffolding for one gate run, it
  # is never pushed, and it is unreachable the moment the copy moves off it.
  local commit
  if git rev-parse --verify --quiet HEAD > /dev/null 2>&1; then
    commit=$(git -c user.name=gate -c user.email=gate@invalid \
               commit-tree "$tree" -p HEAD -m 'the staged tree, gated' 2> "$log")
  else
    commit=$(git -c user.name=gate -c user.email=gate@invalid \
               commit-tree "$tree" -m 'the staged tree, gated' 2> "$log")
  fi
  if [ -z "${commit:-}" ]; then
    fail "could not write a commit for the staged tree"
    cat "$log"
    return 1
  fi

  # A copy left half-made by a killed run is a checkout of a commit and nobody's
  # work, so it can simply go.
  if [ -e "$work" ] && ! git -C "$work" rev-parse --git-dir > /dev/null 2>&1; then
    rm -rf "$work"
    git worktree prune > /dev/null 2>&1
  fi

  local placed=0
  if [ -d "$work" ]; then
    git -c advice.detachedHead=false -C "$work" checkout --detach --force --quiet "$commit" \
      && git -C "$work" clean -qfdx \
      && placed=1
  else
    git -c advice.detachedHead=false worktree add --detach --quiet "$work" "$commit" \
      && placed=1
  fi > "$log" 2>&1
  if [ "$placed" -ne 1 ]; then
    fail "could not materialise the staged tree in $work"
    cat "$log"
    return 1
  fi

  # Three assertions, for the same reason every step in verify.sh asserts a
  # size: a gate that ran against the wrong tree, or against half of one, exits
  # 0 and reads exactly like a pass.
  local got; got=$(git -C "$work" rev-parse 'HEAD^{tree}' 2> /dev/null)
  if [ "$got" != "$tree" ]; then
    fail "the copy holds tree ${got:-none}, and the commit would carry $tree"
    return 1
  fi
  local files; files=$(git -C "$work" ls-files | wc -l | tr -d ' ')
  if [ "$files" -lt 50 ]; then
    fail "the staged tree materialised as $files files; a tree that small is not this repository"
    return 1
  fi
  local dirty; dirty=$(git -C "$work" status --porcelain)
  if [ -n "$dirty" ]; then
    fail "the copy is not a clean checkout of the staged tree:"
    echo "$dirty"
    return 1
  fi

  printf '  %sthe subject is the index: %s files, tree %s%s\n' \
    "$DIM" "$files" "${tree:0:12}" "$OFF"
  printf '  %sgated in %s%s\n' "$DIM" "$work" "$OFF"

  # Its own build cache, so a gate run never invalidates the fingerprints in
  # the developer's target/ -- two source paths sharing one cache means each
  # rebuilds what the other just built.
  #
  # `9>&-`: the run does not inherit the lock. A process the suite leaves
  # running would otherwise hold it for as long as that process lives, and the
  # next gate in this worktree would wait on something that is not a gate.
  CARGO_TARGET_DIR="$gate/target" bash "$work/scripts/verify.sh" 9>&-
}
