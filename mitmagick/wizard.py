# ── mitmagick/wizard.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Merlin — Office-Assistant-style animated character (clippy.js assets)
# ─────────────────────────────────────────────
class MerlinAgent:
    """Loader/animator for a clippy.js 'Merlin' agent. Parses the agent's
    `agent.js` (a `clippy.ready('Merlin', {…})` wrapper around pure JSON) and its
    `map.png` sprite sheet, then hands out composited per-frame ImageTk images and
    each frame's duration. Pure data + image slicing — playback timing is driven by
    whoever consumes it (the test dialog's `.after()` loop).

    `agent.js` shape: `framesize` [w,h], `overlayCount`, and `animations` — a dict
    of name → {frames:[{duration, images:[[x,y],…], …}]}. Each frame's `images`
    are pixel offsets into the sheet (stacked overlays). The sheet has a real alpha
    channel, so frames composite cleanly over any background."""

    DEFAULT_DIR = os.path.expanduser(
        '~/Documents/Projects/Clippy/clippy.js/agents/Merlin')

    @staticmethod
    def _resolve_default_dir():
        """First directory that actually holds the Merlin assets: a copy bundled
        with the app (resource_path('merlin-assets') — used by the packaged .exe
        and by a source checkout that ships the assets) else the standard
        clippy.js path under the user's home. Falls back to the classic path so
        the original 'assets not found' message still points there."""
        candidates = []
        try:
            candidates.append(resource_path('merlin-assets'))
        except Exception:
            dbg('merlin bundled asset path lookup failed', cat='wizard')
        candidates.append(MerlinAgent.DEFAULT_DIR)
        for d in candidates:
            if (os.path.isfile(os.path.join(d, 'agent.js'))
                    and os.path.isfile(os.path.join(d, 'map.png'))):
                return d
        return candidates[-1]

    def __init__(self, assets_dir=None, scale=1.0):
        """Load from `assets_dir` (default: a bundled copy, else the standard
        clippy.js Merlin path). `scale` enlarges (or shrinks) the rendered
        character. On any failure `available()` returns False and `error`
        explains why."""
        self.dir = assets_dir or self._resolve_default_dir()
        self.scale = float(scale)
        self.framesize = (128, 128)
        self.animations = {}
        self.error = ''
        self._sheet = None              # PIL.Image (RGBA)
        self._cache = {}                # (anim, idx) -> ImageTk.PhotoImage
        self._load()

    def display_size(self):
        """The on-screen (scaled) frame size — what the stage Label should be."""
        w, h = self.framesize
        return (max(1, round(w * self.scale)), max(1, round(h * self.scale)))

    def _load(self):
        """Parse agent.js + open map.png; record `error` and bail on failure."""
        agent = os.path.join(self.dir, 'agent.js')
        sheet = os.path.join(self.dir, 'map.png')
        try:
            from PIL import Image          # noqa: F401  (probe availability)
        except Exception:
            dbg_warn('merlin load skipped: Pillow not installed', cat='wizard')
            self.error = 'Pillow (PIL) is not installed — pip install pillow.'
            return
        if not (os.path.isfile(agent) and os.path.isfile(sheet)):
            dbg_warn('merlin assets not found', cat='wizard', dir=self.dir)
            self.error = (f'Merlin assets not found in:\n{self.dir}\n\n'
                          'Expected agent.js + map.png (clippy.js Merlin agent).')
            return
        try:
            raw = open(agent, encoding='utf-8', errors='replace').read()
            m = re.search(r"clippy\.ready\(\s*'[^']*'\s*,\s*(\{.*\})\s*\)\s*;?\s*$",
                          raw, re.S)
            if not m:
                self.error = 'agent.js is not in the expected clippy.ready(...) form.'
                return
            data = json.loads(m.group(1))
            self.framesize = tuple(data.get('framesize', [128, 128]))
            self.animations = data.get('animations', {})
            from PIL import Image
            self._sheet = Image.open(sheet).convert('RGBA')
            dbg_ok('merlin assets loaded', cat='wizard',
                   animations=len(self.animations))
        except Exception as e:
            dbg_exc('loading merlin assets', cat='wizard', dir=self.dir)
            self.error = f'Failed to load Merlin assets: {e}'
            self.animations = {}

    def available(self):
        """True when the sheet + at least one animation loaded."""
        return bool(self._sheet is not None and self.animations)

    def names(self):
        """Sorted animation names."""
        return sorted(self.animations)

    def frames(self, anim):
        """The raw frame list for `anim` (empty when unknown)."""
        a = self.animations.get(anim)
        return a.get('frames', []) if a else []

    def duration(self, anim, idx):
        """Frame `idx`'s duration in ms (clamped to a sane minimum)."""
        fr = self.frames(anim)
        if 0 <= idx < len(fr):
            return max(20, int(fr[idx].get('duration', 100)))
        return 100

    def frame_image(self, anim, idx):
        """A cached ImageTk.PhotoImage for frame `idx` of `anim`: the frame's
        overlay images composited over transparency. None when out of range or a
        frame carries no image (a pure pause)."""
        key = (anim, idx)
        if key in self._cache:
            return self._cache[key]
        fr = self.frames(anim)
        if not (self._sheet is not None and 0 <= idx < len(fr)):
            return None
        imgs = fr[idx].get('images') or []
        if not imgs:
            self._cache[key] = None
            return None
        from PIL import Image, ImageTk
        w, h = self.framesize
        canvas = Image.new('RGBA', (w, h), (0, 0, 0, 0))
        for off in imgs:
            try:
                x, y = int(off[0]), int(off[1])
                tile = self._sheet.crop((x, y, x + w, y + h))
                canvas.alpha_composite(tile)
            except Exception:
                continue
        if self.scale != 1.0:
            canvas = canvas.resize(self.display_size(), Image.LANCZOS)
        photo = ImageTk.PhotoImage(canvas)
        self._cache[key] = photo
        return photo


class WizardAnimator:
    """Drives the Merlin sprite on a Tk Label, following each clippy.js animation's
    own frame graph (`branching` + `exitBranch`) so the looping "…-ing" animations
    cycle SEAMLESSLY — exactly as the asset intended — instead of being restarted
    from frame 0 (which stuttered). A self-looping animation runs continuously until
    `end_loop()` asks it to exit, at which point it follows its `exitBranch` path to
    a graceful end. Names the loaded agent lacks are skipped.

    Cycles (anim.txt): open → idle (random moves with rests) → listening (read loop)
    while typing → thinking (loop) while the model is silent → sending (write loop)
    while output streams → close; plus a trick on a MitMagick-widget click."""

    OPEN = ['Announce', 'Greet', 'Wave', 'Show']
    CLOSE = ['Greet', 'Wave', 'Hide']
    # Random idle moves — NO sleep (Idle3_*); those are reserved for the sleep loop.
    IDLE = ['Idle1_1', 'Idle1_2', 'Idle1_3', 'Idle1_4', 'Idle2_1', 'Idle2_2']
    # Sleep = a one-off yawn/stretch (Idle3_1, frames 0..SLEEP_YAWN_END) followed by
    # the looping sleep (Idle3_2, head drooping). Looping the yawn was the "endless
    # yawn" bug.
    SLEEP_YAWN = 'Idle3_1'
    SLEEP_YAWN_END = 23                 # last yawn frame (before the standing tail)
    SLEEP_LOOP = 'Idle3_2'
    LISTEN_START = ['Confused', 'Hearing_1', 'Hearing_2', 'Hearing_3', 'Hearing_4',
                    'StartListening']
    # Self-looping animations (loop via `branching`, exit via `exitBranch`).
    LISTEN_LOOPS = ['Reading']
    THINK_LOOPS = ['Searching']         # ONLY the seeing/scry-orb loop (SCRY)
    SEND_LOOPS = ['Writing']            # the writing loop while output streams
    SUGGEST = 'Suggest'                 # the lightbulb "idea!" gesture (one-shot)
    # Reaction animations. The magic spell = DoMagic1 (raise wand to its peak) →
    # DoMagic2 (cast + settle the wand down ONCE) → RestPose.
    DOMAGIC1_PEAK = 11                  # last DoMagic1 frame (wand at its peak);
    #                                     f13–f18 lower the wand back, so we skip them.
    DOMAGIC2_END = 10                   # last DoMagic2 frame (wand first settles low);
    #                                     f11+ bob the wand up/down again — skip them.
    SCRY = 'Searching'                  # gaze into the scry orb (looped)
    SCRY_MS = (5000, 8000)             # how long to gaze before returning to idle
    APPLAUSE = 'Congratulate'           # all tests in a node done (one-shot)
    TROPHY = 'Congratulate_2'           # every test overall done (one-shot)
    PROCESS = 'Processing'              # processing loop (also a fuzzer "working" anim)
    FUZZ_MAX_MS = 900000                # safety cap: auto-finish a held fuzzer anim
    #                                     after 15 min if the 'done' signal is missed
    REST = 'RestPose'
    IDLE_REST_MS = 5000                 # fixed 5 s pause between idle moves
    INACTIVITY_MS = 600000              # → sleep after 10 min with no interaction
    _EXIT_GUARD = 80                    # max steps while exiting (loop-path safety)

    def __init__(self, stage_label, agent, tk_widget):
        """`stage_label` is painted on; `agent` is the MerlinAgent; `tk_widget` is
        any live widget used for `.after`."""
        self.label = stage_label
        self.agent = agent
        self.tk = tk_widget
        self._mode = 'off'              # off/open/idle/listening/thinking/sending/
        #                                 trick/fuzzing/sleeping/waking/close
        self._frame_after = None
        self._gap_after = None
        self._idle_exit_after = None
        self._wind_after = None
        self._inactive_after = None
        self._fuzz_after = None         # safety cap for a held fuzzer animation
        self._fuzz_kind = None          # which fuzzer anim is currently held
        self._minsend_after = None      # min-visible writing timer (fast replies)
        self._pending_stop = False      # output finished mid thinking→sending
        self._cur_photo = None
        # active frame-graph run
        self._cur_anim = None
        self._cur_frames = []
        self._cur_idx = 0
        self._on_end = None
        self._exit = False
        self._exit_steps = 0
        # active loop state
        self._loop_anim = None
        self._loop_then = None
        self._loop_stop = False

    # ── frame-graph playback (clippy.js semantics) ──
    def _show(self, anim, idx):
        """Paint frame `idx` of `anim` (a frame with no image leaves the last one
        up), keeping a ref so Tk can't GC it."""
        photo = self.agent.frame_image(anim, idx)
        if photo is not None:
            try:
                self.label.config(image=photo)
            except tk.TclError:
                return
            self._cur_photo = photo

    def _run(self, anim, on_end=None):
        """Play `anim` by following its branching/exitBranch graph; `on_end` fires
        when it reaches a terminal frame. Replaces any running animation."""
        self._cancel_frames()
        frames = self.agent.frames(anim)
        if not frames:
            self._frame_after = self.tk.after(1, on_end) if on_end else None
            return
        self._cur_anim = anim
        self._cur_frames = frames
        self._cur_idx = 0
        self._exit = False
        self._exit_steps = 0
        self._on_end = on_end
        self._step()

    def _step(self):
        """Show the current frame, then schedule the next per the frame graph."""
        frames = self._cur_frames
        i = self._cur_idx
        if i < 0 or i >= len(frames):
            self._frame_after = None
            cb, self._on_end = self._on_end, None
            if cb:
                cb()
            return
        frame = frames[i]
        self._show(self._cur_anim, i)
        dur = max(20, int(frame.get('duration', 100) or 0))
        self._cur_idx = self._next_index(frame, i)
        self._frame_after = self.tk.after(dur, self._step)

    def _next_index(self, frame, i):
        """Next frame index: exitBranch while exiting, else a weighted `branching`
        pick, else the following frame."""
        if self._exit:
            self._exit_steps += 1
            if self._exit_steps > self._EXIT_GUARD:
                return len(self._cur_frames)        # force terminal
            eb = frame.get('exitBranch')
            return int(eb) if eb is not None else i + 1
        br = frame.get('branching')
        if br and br.get('branches'):
            rnd = random.random() * 100
            for b in br['branches']:
                w = b.get('weight', 0)
                if rnd <= w:
                    return int(b['frameIndex'])
                rnd -= w
        return i + 1

    def request_exit(self):
        """Tell the running animation to wind down via its exitBranch path."""
        self._exit = True

    def _run_linear(self, anim, on_end=None, last=None):
        """Play `anim` strictly frame 0→`last` (inclusive; default the last frame)
        in order, ignoring branching/exitBranch, then call `on_end`. Used to play a
        specific frame range — e.g. DoMagic1 only up to its wand peak, or the yawn
        without its standing tail."""
        self._cancel_frames()
        frames = self.agent.frames(anim)
        if not frames:
            self._frame_after = self.tk.after(1, on_end) if on_end else None
            return
        end_i = len(frames) if last is None else min(len(frames), last + 1)
        self._cur_anim = anim
        st = {'i': 0}

        def step():
            i = st['i']
            if i >= end_i:
                self._frame_after = None
                if on_end:
                    on_end()
                return
            self._show(anim, i)
            dur = max(20, int(frames[i].get('duration', 100) or 0))
            st['i'] += 1
            self._frame_after = self.tk.after(dur, step)
        step()

    def _play_sequence(self, anims, on_end=None):
        """Play a list of (one-shot) animations back to back, then call `on_end`."""
        q = [a for a in anims if a]

        def nxt():
            if not q:
                if on_end:
                    on_end()
                return
            self._run(q.pop(0), nxt)
        nxt()

    def _pick(self, names):
        """A random animation the agent actually has (else RestPose)."""
        avail = [n for n in names if self.agent.frames(n)]
        return random.choice(avail) if avail else self.REST

    def _cancel_frames(self):
        if self._frame_after is not None:
            try:
                self.tk.after_cancel(self._frame_after)
            except Exception:
                pass
            self._frame_after = None

    def _cancel_gap(self):
        """Cancel both the idle-rest timer and the idle-loop wind-down nudge (any
        mode transition calls this, so a stray nudge can't exit a later cycle)."""
        for attr in ('_gap_after', '_idle_exit_after', '_wind_after',
                     '_fuzz_after', '_minsend_after'):
            t = getattr(self, attr, None)
            if t is not None:
                try:
                    self.tk.after_cancel(t)
                except Exception:
                    pass
                setattr(self, attr, None)

    def stop(self):
        """Halt everything (teardown)."""
        self._mode = 'off'
        self._on_end = None
        self._cancel_frames()
        self._cancel_gap()
        self._cancel_inactivity()

    # ── seamless loop (listening / thinking / sending) ──
    def _start_loop(self, anim):
        """Run a self-looping animation; it cycles smoothly until `end_loop()`."""
        self._loop_anim = anim
        self._run(anim, self._loop_ended)

    def _loop_ended(self):
        """The loop reached a terminal frame: if a stop was requested, finish;
        otherwise the asset's own loop ran out, so restart it (at its designed
        seam, not a hard jump to frame 0)."""
        if self._loop_stop:
            self._finish_loop()
        else:
            self._run(self._loop_anim, self._loop_ended)

    def end_loop(self, then):
        """Wind the active loop (or intro) down and then run `then`. Asks the
        animation to play its exitBranch tail, but force-finishes after a short
        window so a freeze/loop-on-exit animation (e.g. Hearing/StartListening)
        can't stall the transition."""
        self._loop_then = then
        self._loop_stop = True
        if self._frame_after is None:
            self._finish_loop()
            return
        self.request_exit()
        if self._wind_after is None:
            self._wind_after = self.tk.after(500, self._finish_loop)

    def _finish_loop(self):
        """Run the pending `then` exactly once (from either the exit-tail reaching
        a terminal frame, or the wind-down timeout)."""
        if self._wind_after is not None:
            try:
                self.tk.after_cancel(self._wind_after)
            except Exception:
                pass
            self._wind_after = None
        if not self._loop_stop or self._loop_then is None:
            return
        then = self._loop_then
        self._loop_then = None
        self._loop_stop = False
        self._cancel_frames()
        then()

    # ── open / close ──
    def play_open(self, then):
        """Open cycle: one random greeting, then `then` (idle)."""
        self._mode = 'open'
        self._cancel_gap()
        self._run(self._pick(self.OPEN), then)

    def play_close(self, on_done):
        """Close cycle: one random farewell (greet/wave/hide), then `on_done`."""
        self._mode = 'close'
        self._cancel_gap()
        self._run(self._pick(self.CLOSE), on_done)

    # ── idle ──
    def start_idle(self):
        """Idle cycle: rest, then random idle moves with random 7–14 s rests. Arms
        the inactivity timer that drops the wizard into a sleep loop after a stretch
        with no user interaction."""
        self._mode = 'idle'
        self._cancel_gap()
        self._cancel_frames()
        self._show(self.REST, 0)
        self._schedule_idle()
        self._arm_inactivity()

    def _schedule_idle(self):
        if self._mode != 'idle':
            return
        self._cancel_gap()
        self._gap_after = self.tk.after(self.IDLE_REST_MS, self._do_idle)

    def _do_idle(self):
        if self._mode != 'idle':
            return

        def after_idle():
            if self._idle_exit_after is not None:
                try:
                    self.tk.after_cancel(self._idle_exit_after)
                except Exception:
                    pass
                self._idle_exit_after = None
            if self._mode != 'idle':
                return
            self._show(self.REST, 0)
            self._schedule_idle()
        self._run(self._pick(self.IDLE), after_idle)
        # Some idle moves (Idle2_*) self-loop forever; nudge them to wind down via
        # exitBranch after a short random spell so the cycle keeps moving.
        self._idle_exit_after = self.tk.after(
            random.randint(2500, 5000), self.request_exit)

    # ── sleep / wake (inactivity) ──
    def _arm_inactivity(self):
        """(Re)start the no-interaction → sleep countdown."""
        self._cancel_inactivity()
        self._inactive_after = self.tk.after(self.INACTIVITY_MS, self._go_sleep)

    def _cancel_inactivity(self):
        if self._inactive_after is not None:
            try:
                self.tk.after_cancel(self._inactive_after)
            except Exception:
                pass
            self._inactive_after = None

    def _go_sleep(self):
        """No interaction for INACTIVITY_MS: drop the idle cycle, yawn ONCE, then
        loop the sleeping animation until poked awake."""
        self._inactive_after = None
        if self._mode != 'idle':
            return
        self._mode = 'sleeping'
        self._cancel_gap()              # stop the random idle gestures
        self._loop_then = self.start_idle
        self._loop_stop = False
        sleep = self.SLEEP_LOOP if self.agent.frames(self.SLEEP_LOOP) else self.REST

        def to_sleep():
            if self._mode != 'sleeping':
                return
            if self._loop_stop:         # poked awake during the yawn
                self._finish_loop()
            else:
                self._start_loop(sleep)
        if self.agent.frames(self.SLEEP_YAWN):
            self._run_linear(self.SLEEP_YAWN, to_sleep, last=self.SLEEP_YAWN_END)
        else:
            to_sleep()

    def poke(self):
        """Register a user interaction. Wakes the wizard if it's asleep (returning
        True so the caller skips its normal action this time); otherwise just
        resets the inactivity countdown. Returns False when no wake was needed."""
        if self._mode == 'sleeping':
            self.wake()
            return True
        if self._mode == 'idle':
            self._arm_inactivity()
        return False

    def wake(self):
        """Wake from sleep: play the sleep animation's own wake-up tail (its
        exitBranch path — Merlin has no separate wake animation), then resume the
        normal idle cycle."""
        if self._mode != 'sleeping':
            return
        self._mode = 'waking'
        self.end_loop(self.start_idle)

    # ── listening (user typing in chat) ──
    def start_listening(self):
        """Typing cycle: a brief listen-start pose (confused/hearing/startlistening,
        which freeze rather than end), then a seamless reading loop. The lead-in is
        time-boxed (not waited on to terminate). Only engages from idle."""
        if self._mode != 'idle':
            return
        self._mode = 'listening'
        self._cancel_gap()
        self._loop_then = self.start_idle
        self._loop_stop = False
        self._run(self._pick(self.LISTEN_START))      # plays / freezes, no on_end
        self._gap_after = self.tk.after(
            random.randint(800, 1400), self._listen_to_read)

    def _listen_to_read(self):
        """Lead-in finished: drop into the reading loop (unless a stop is pending)."""
        self._gap_after = None
        if self._mode != 'listening':
            return
        if self._loop_stop:
            self._finish_loop()
        else:
            self._start_loop(self._pick(self.LISTEN_LOOPS))

    def end_listening(self):
        """Chat deselected without sending: wind the read loop down → idle."""
        self.end_loop(self.start_idle)

    def go_thinking(self):
        """User sent input: switch to the thinking cycle, winding down a listening
        loop first if one is running."""
        self._pending_stop = False      # fresh request
        if self._mode in ('listening',):
            self.end_loop(self.start_thinking)
        else:
            self.start_thinking()

    # ── thinking (model is silent) ──
    def start_thinking(self):
        """Thinking cycle: confused, then a seamless seeing/scry-orb loop (SCRY)."""
        self._mode = 'thinking'
        self._cancel_gap()
        self._loop_then = self.start_idle
        self._loop_stop = False
        loop = self._pick(self.THINK_LOOPS)

        def after_intro():
            if self._mode != 'thinking':
                return
            if self._loop_stop:
                self._loop_ended()
            else:
                self._start_loop(loop)
        if self.agent.frames('Confused'):
            self._run('Confused', after_intro)
        else:
            after_intro()

    def thinking_to_sending(self):
        """Output started: wind the thinking loop down, flash the lightbulb (a
        one-shot 'idea!' Suggest), then begin the writing loop while output
        streams."""
        self.end_loop(self._lightbulb_to_sending)

    def _lightbulb_to_sending(self):
        """Play the lightbulb (Suggest) once, then drop into the writing loop."""
        self._mode = 'sending'
        self._cancel_gap()
        if self.agent.frames(self.SUGGEST):
            self._run_linear(self.SUGGEST, self.start_sending)
        else:
            self.start_sending()

    # ── sending (output is streaming) ──
    def start_sending(self):
        """Sending cycle: ONLY the seamless writing loop (the one-shot lightbulb
        plays just before this, in _lightbulb_to_sending)."""
        self._mode = 'sending'
        self._cancel_gap()
        self._loop_then = self.start_idle
        self._loop_stop = False
        self._start_loop(self._pick(self.SEND_LOOPS))
        # If the output already finished while we were still transitioning out of
        # thinking (a fast / non-streamed reply), show the writing loop for a brief
        # minimum so the sending animation is always seen, then wind down to idle.
        if self._pending_stop:
            self._pending_stop = False
            self._minsend_after = self.tk.after(700, self.stop_sending)

    def stop_sending(self):
        """Output finished: wind the writing loop down → idle. If the writing
        animation hasn't started yet (output raced the thinking→sending
        transition), defer — start_sending will play it briefly then call back."""
        if self._mode == 'thinking':
            self._pending_stop = True
            return
        self.end_loop(self.start_idle)

    # ── trick (clicking a MitMagick widget) ──
    def react(self, kind='magic'):
        """React to a MitMagick action. 'fuzzer'/'scry' begin a sustained 'working'
        loop held until 'fuzzer_done'/'scry_done'; 'applause'/'trophy'/'lightbulb'
        are one-shot celebrations; everything else (only while idle) casts the
        magic spell. Wakes the wizard first if it's asleep."""
        if kind == 'fuzzer_done':
            self.stop_fuzzing()         # mode is 'fuzzing' here, not 'idle'
            return
        if kind == 'scry':              # AI scheduling started — gaze into the orb
            self.start_scrying()
            return
        if kind == 'scry_done':         # scheduling finished — lightbulb idea
            self.finish_scrying()
            return
        if self._mode == 'sleeping':
            self.wake()
            return
        if self._mode != 'idle':
            return
        if kind == 'fuzzer':
            self.start_fuzzing()
        elif kind == 'applause':
            self._play_oneshot(self.APPLAUSE)
        elif kind == 'trophy':
            self._play_oneshot(self.TROPHY)
        elif kind == 'lightbulb':
            self._play_oneshot(self.SUGGEST)
        else:
            self.do_magic()

    def _play_oneshot(self, anim):
        """Play a single non-looping animation, then return to idle. From idle."""
        if not self.agent.frames(anim):
            self.start_idle()
            return
        self._mode = 'trick'
        self._cancel_gap()
        self._run_linear(anim, self.start_idle)

    # ── scrying (sustained while the AI schedules tests) ──
    def start_scrying(self):
        """AI test-scheduling started: a sustained scry-orb (Searching) loop held
        until finish_scrying(). Only engages from idle."""
        if self._mode != 'idle':
            return
        self._mode = 'scrying'
        self._cancel_gap()
        self._cancel_inactivity()
        self._loop_then = self.start_idle
        self._loop_stop = False
        self._start_loop(self.SCRY)

    def finish_scrying(self):
        """Scheduling finished: wind the scry loop down, then the lightbulb 'idea!'
        (Suggest) once → idle."""
        if self._mode == 'scrying':
            self.end_loop(lambda: self._play_oneshot(self.SUGGEST))
        elif self._mode == 'idle':
            self._play_oneshot(self.SUGGEST)

    def do_magic(self):
        """Cast: DoMagic1 (up to the wand peak — skip its lowering return) flows
        straight into DoMagic2 (up to where the wand first settles low — skip its
        repeated wand-bobbing), then RestPose. Played linearly so branching can't
        cut it short. One continuous spell, wand settles down exactly once."""
        self._mode = 'trick'
        self._cancel_gap()
        if not self.agent.frames('DoMagic1'):
            self.start_idle()
            return
        self._run_linear(
            'DoMagic1',
            lambda: self._run_linear('DoMagic2', self.start_idle,
                                     last=self.DOMAGIC2_END),
            last=self.DOMAGIC1_PEAK)

    # ── fuzzer (sustained while a fuzz run is in flight) ──
    def start_fuzzing(self):
        """Fuzzer started: enter a sustained 'working' state — ONLY the processing
        loop — and keep it going until stop_fuzzing() (the fuzz run completes).
        Only engages from idle."""
        if self._mode != 'idle':
            return
        self._mode = 'fuzzing'
        self._cancel_gap()
        self._cancel_inactivity()       # no sleeping while a fuzz run is in flight
        self._fuzz_kind = 'processing'
        # Safety: auto-finish if the 'done' signal never arrives.
        self._fuzz_after = self.tk.after(self.FUZZ_MAX_MS, self.stop_fuzzing)
        self._loop_then = self.start_idle
        self._loop_stop = False
        self._start_loop(self.PROCESS)

    def stop_fuzzing(self):
        """Fuzz run finished: wind the processing loop down → idle."""
        if self._mode != 'fuzzing':
            return
        if self._fuzz_after is not None:
            try:
                self.tk.after_cancel(self._fuzz_after)
            except Exception:
                pass
            self._fuzz_after = None
        self.end_loop(self.start_idle)


class WizardMemory:
    """Two-tier persistent store for the Wizard, in ~/.mitmagick/:

      • conversation.json — the running CHAT HISTORY (a log of raw exchanges). It
        is NOT replayed into the chat (each open starts fresh) and is NOT fed back
        as context; it's a record you can clear ("Clear chat history").
      • memory.md — distilled AI MEMORY: a terse bullet list of durable findings
        (targets, endpoints, vulns, what worked/failed). This IS injected as
        silent context on every request, so the Wizard answers consistently about
        earlier discoveries even in a brand-new chat. It's refreshed by a
        background model pass when a chat closes, and cleared by "Clear AI memory".

    All file operations fail silently — a memory hiccup must never break the chat.
    """

    DIR = os.path.expanduser('~/.mitmagick')
    LOG_FILE = 'conversation.json'
    NOTES_FILE = 'memory.md'
    LOG_MAX = 400                # messages kept in the raw log
    NOTES_MAX = 4000             # characters kept in the distilled notes

    @classmethod
    def _p(cls, name):
        return os.path.join(cls.DIR, name)

    # ── distilled AI memory (memory.md) ──
    @classmethod
    def load_notes(cls):
        """The distilled memory text ('' when absent)."""
        try:
            with open(cls._p(cls.NOTES_FILE), encoding='utf-8') as f:
                return f.read().strip()
        except Exception:
            dbg('wizard memory notes unavailable', cat='wizard')
            return ''

    @classmethod
    def save_notes(cls, text):
        try:
            os.makedirs(cls.DIR, exist_ok=True)
            with open(cls._p(cls.NOTES_FILE), 'w', encoding='utf-8') as f:
                f.write((text or '').strip()[:cls.NOTES_MAX] + '\n')
            dbg_ok('wizard memory notes saved', cat='wizard',
                   chars=len((text or '').strip()[:cls.NOTES_MAX]))
        except Exception:
            dbg_exc('saving wizard memory notes', cat='wizard')

    @classmethod
    def clear_notes(cls):
        try:
            os.remove(cls._p(cls.NOTES_FILE))
        except Exception:
            dbg('wizard memory notes clear (nothing to remove)', cat='wizard')

    # ── raw chat history (conversation.json) ──
    @classmethod
    def append_log(cls, messages):
        """Append exchanges (list of {role, content}) to the running chat log."""
        try:
            os.makedirs(cls.DIR, exist_ok=True)
            prior = []
            try:
                with open(cls._p(cls.LOG_FILE), encoding='utf-8') as f:
                    loaded = json.load(f)
                    if isinstance(loaded, list):
                        prior = loaded
            except Exception:
                dbg('wizard chat log unreadable, starting fresh', cat='wizard')
                prior = []
            prior.extend({'role': m['role'], 'content': m['content']}
                         for m in messages if m.get('role') in ('user', 'assistant'))
            with open(cls._p(cls.LOG_FILE), 'w', encoding='utf-8') as f:
                json.dump(prior[-cls.LOG_MAX:], f, ensure_ascii=False, indent=2)
        except Exception:
            dbg_exc('appending to wizard chat log', cat='wizard')

    @classmethod
    def clear_log(cls):
        try:
            os.remove(cls._p(cls.LOG_FILE))
        except Exception:
            dbg('wizard chat log clear (nothing to remove)', cat='wizard')

    # ── distillation (runs on a background thread when a chat closes) ──
    @classmethod
    def distill(cls, ai, model, session):
        """Fold `session` (list of {role, content}) into the distilled notes via
        the model, and save them. Blocking — call from a daemon thread."""
        if not session or ai is None:
            return
        prior = cls.load_notes()
        convo = '\n'.join(
            f"{'User' if m['role'] == 'user' else 'Wizard'}: {m['content']}"
            for m in session if m.get('role') in ('user', 'assistant'))
        if not convo.strip():
            return
        dbg_info('wizard memory distill', cat='wizard',
                 model=model or getattr(ai, 'model', ''),
                 backend=type(ai).__name__, msgs=len(session))
        prompt = (
            "You keep terse running notes for an AUTHORISED security engagement. "
            "Merge the latest CONVERSATION into the CURRENT NOTES and output the "
            "UPDATED notes as a short plain bullet list of durable facts worth "
            "remembering: targets/hosts, endpoints and paths, discovered "
            "vulnerabilities and exactly where, techniques that worked or failed, "
            "useful payloads, credentials, flags. Keep prior facts, add new ones, "
            "drop chit-chat. Under 30 lines. Output ONLY the bullet list — no "
            "preamble, no flourish.\n\n"
            f"CURRENT NOTES:\n{prior or '(none yet)'}\n\n"
            f"CONVERSATION:\n{convo}\n\nUPDATED NOTES:")
        try:
            notes = ai.chat_stream([{'role': 'user', 'content': prompt}],
                                   model=model)
            if notes and not notes.lstrip().startswith('['):
                cls.save_notes(notes)
                dbg_ok('wizard memory distilled', cat='wizard',
                       notes_len=len(notes))
            else:
                dbg_warn('wizard memory distill produced no usable notes',
                         cat='wizard')
        except Exception:
            dbg_exc('wizard memory distill failed', cat='wizard')


class EnginePowerBar(tk.Frame):
    """The ON/OFF button of the AI engine set in Manage AI, and its state:
    'Ollama online' / 'Claude online' … or 'Server offline'. The button is blocked
    for Claude and for a Host on another machine (only the state is shown)."""
    POLL_MS = 5000                  # how often the state is checked
    CLAUDE_POLL_MS = 60000          # … with Claude (it runs the CLI)

    def __init__(self, parent, window, settings_source):
        """`window`: the main window (it outlives the Wizard popup);
        `settings_source()` returns the live app settings."""
        super().__init__(parent, bg=C['bg'])
        self._window, self._settings = window, settings_source
        self._online = None          # None = not known yet
        self._busy = ''              # 'Starting…' / 'Stopping…' meanwhile
        self._seq = 0                # numbers the checks (drops old ones)
        self._job = None
        self.btn = Btn(self, text='OFF', width=5, font=C['font_b'],
                       command=self._click)
        self.btn.pack(side='left')
        self.label = tk.Label(self, bg=C['bg'], font=C['font_b'], anchor='w')
        self.label.pack(side='left', padx=(6, 0))
        attach_tooltip(self.btn,
                       'Turns the AI engine set in Manage AI on (green) or off '
                       '(red). Ollama is a system service, so your password may '
                       'be asked for. llama.cpp serves every downloaded model; '
                       'Strata one: the chosen model, else the newest. Blocked '
                       'for Claude and for a Host on another machine.')
        self.refresh()

    def _target(self):
        """(engine, Host) set in Manage AI; ('claude', '') for Claude."""
        s = self._settings() or {}
        if s.get('ai_provider') == 'claude':
            return 'claude', ''
        engine = s.get('ollama_engine') or 'ollama'
        return engine, norm_ollama_host(engine_hosts(s).get(engine))

    def paint(self):
        engine, host = self._target()
        local = engine != 'claude' and engine_local_port(host) is not None
        on = bool(local and self._online)
        bg = C['btn'] if not local else C['ok'] if on else C['err']
        name = 'Claude' if engine == 'claude' else engine_label(engine)
        text, fg = 'Server offline', C['err']
        if self._busy or self._online is None:
            text, fg = self._busy or 'Checking…', C['black']
        elif self._online:
            text, fg = '%s online' % name, C['ok']
        try:
            self.btn.config(
                text='ON' if on else 'OFF', bg=bg, activebackground=bg,
                fg='#ffffff', activeforeground='#ffffff',
                disabledforeground='#d0d0d0' if local else C['shadow'],
                state='normal' if local and not self._busy
                and self._online is not None else 'disabled')
            self.label.config(text=text, fg=fg)
        except tk.TclError:
            pass

    def refresh(self, changed=False):
        """Check the state on a worker thread, now and then every few seconds.
        `changed`: the settings changed, so the shown state is not theirs."""
        if not self.winfo_exists():
            return
        if self._job is not None:
            self.after_cancel(self._job)
        if changed:
            self._online = None
        self._seq += 1
        seq, (engine, host) = self._seq, self._target()
        self.paint()
        self._job = self.after(self.CLAUDE_POLL_MS if engine == 'claude'
                               else self.POLL_MS, self.refresh)
        inbox = UiInbox.of(self)

        def done(online):
            if seq == self._seq and not self._busy:
                self._online = online
                self.paint()

        def worker():
            online = claude_logged_in() if engine == 'claude' \
                else engine_running(engine, host)
            inbox.post(lambda: done(online))

        threading.Thread(target=worker, daemon=True).start()

    def _click(self):
        """Stop the engine, or start it and record a connection test, so its
        models are listed in Manage AI and the status bar reads ON."""
        engine, host = self._target()
        s = dict(self._settings() or {})
        stop, tested = bool(self._online), []
        self._busy = 'Stopping…' if stop else 'Starting…'
        self.paint()

        def work():
            if stop:
                return engine_stop(engine, host)
            ok, msg = engine_start(engine, host, s.get('num_ctx') or 8192,
                                   (s.get('wizard_model'), s.get('gguf_install')))
            if ok:
                tested.append(test_engine(engine, host)[0])
            return ok, msg

        def done(ok):
            if ok and stop:
                forget_engine_test([engine])
            for rec in tested:
                mark_ai_tested('ollama', rec)
                set_ollama_test(rec)
            self._busy = ''
            self.refresh(changed=True)
        run_engine_work(self._window, work, done)


class WizardAssistantDialog(tk.Toplevel):
    """The animated Wizard: a Merlin character that runs the anim.txt cycles —
    greets on open, idles with rests, reacts while you type in the chat, thinks
    while `wizard-ai` is silent, performs a contextual sending animation while it
    streams its reply, celebrates when you click a MitMagick widget, and plays a
    farewell on close (deferring the close until the animation finishes).

    Each chat starts FRESH (no replayed output). Continuity comes from
    WizardMemory (~/.mitmagick/): the distilled `memory.md` is injected as silent
    context so the Wizard recalls earlier findings, while the raw chat log is kept
    separately. Right-click the wizard to clear the current chat."""

    def __init__(self, parent, agent, ai, model='',
                 geometry='', on_geometry=None,
                 node_source=None, history_source=None, tech_source=None,
                 schedule=None, character_enabled=True, node_entry_source=None,
                 view_opts=None, on_view=None, settings_source=None):
        """Build over a loaded MerlinAgent + the app's `ollama` client. `geometry`
        ('WxH+X+Y') restores the last position/size; `on_geometry(geom)` is called
        with the current geometry when the popup closes so it can be remembered.
        `node_source`/`history_source`/`tech_source` are callables returning a list
        of (label, analyzable_text) tuples for the Analyze buttons (graph nodes,
        proxy history, tech fingerprints) — each may target one item or ALL.
        `node_entry_source` returns (node_id, label, brief) per node for the Test
        Scheduler (without it the label doubles as the id). `schedule` is the
        app-owned per-node test-schedule dict (node_id -> list of {'text',
        'done'}) the Test Scheduler reads/writes (persists across re-opens); keyed
        by id, a node's tests follow it through a rename. Manage AI is opened from Options ▾ ▸ Guidance ▸ AI-Helper.
        `character_enabled=False` leaves the character's
        place empty and shows the transcript in a plain text box instead of the
        speech balloon; see set_character_enabled(). `settings_source()` returns
        the live app settings, for the engine's ON/OFF button."""
        super().__init__(parent, bg=C['bg'])
        self.agent = agent
        self.ai = ai
        self.model = model
        self.on_geometry = on_geometry
        self._settings_source = settings_source or dict
        self.node_source = node_source
        self.node_entry_source = node_entry_source
        self.history_source = history_source
        self.tech_source = tech_source
        # Options ▾ ▸ View toggles for the chat transcript (app-persisted via
        # on_view(dict)): 'code_as_text' drops the code formatting (monospace +
        # shaded box); 'color_schema' colours code with the syntax palette.
        vo = dict(view_opts or {})
        self._view = {'code_as_text': bool(vo.get('code_as_text', False)),
                      'color_schema': bool(vo.get('color_schema', True))}
        self.on_view = on_view
        # Web-security knowledge base behind the Wizard (the notes that match a
        # question are folded into the chat context). Display-only browsing was replaced by the
        # Test Scheduler; the AI grounding stays.
        self.kb = getattr(ai, 'kb', None)
        # MitMagick's own Examples + Cheat sheets, and the Wizard model file
        # (persona + operating manual) applied as the leading system message.
        self.tips_kb = getattr(ai, 'tips_kb', None)
        self.system_prompt = wizard_system_prompt()
        # Per-node test schedule (app-owned so it survives re-opening the popup).
        self.schedule = schedule if schedule is not None else {}
        self._sched_node = None         # the node_id currently shown
        self.title('Wizard')
        self.configure(bg=C['bg'])
        self.history = []                       # fresh session (nothing replayed)
        self.memory_notes = WizardMemory.load_notes()   # silent distilled context
        self._busy = False
        self._closing = False
        self._stream_cancel = False
        self._first_token = True
        self._wiz_buf = []
        self.animator = None
        self._character_on = bool(character_enabled)
        self._build()
        # Restore the last position/size (after _build so it isn't overridden by
        # geometry-propagation from the children).
        if geometry:
            try:
                self.geometry(geometry)
            except tk.TclError:
                pass
        # The chat opens at its first line / column (new replies still follow).
        self.after_idle(lambda: text_view_home(self.transcript))
        if self._character_on and not self.agent.available():
            self._show_error()
            self.protocol('WM_DELETE_WINDOW', self.destroy)
            return
        # Right-click the wizard (or its empty place) to clear the current chat.
        self.stage.bind('<Button-3>', self._on_forget_menu)
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        self._sync_character()

    @property
    def _balloon_bg(self):
        # The speech balloon has its own colour (wizard_bubble), so a style can
        # set it apart from its tooltip balloon — Luna keeps the Classic yellow
        # here while its tooltips stay XP cream. Falls back to the tooltip colour.
        return C.get('wizard_bubble') or C['balloon_bg']

    def _on_style(self):
        """Repaint the speech balloon from the new palette on a live style switch.
        The fresh redraw is deferred to after_idle so it runs once the generic
        restyle walk (which also remaps the balloon canvas) has finished —
        otherwise that walk would re-map the colours we just set."""
        def repaint():
            if not getattr(self, 'balloon', None) or not self.balloon.winfo_exists():
                return
            if self._character_on:
                try:
                    self._balloon_inner.config(bg=self._balloon_bg)
                    self.transcript.config(bg=self._balloon_bg)
                except tk.TclError:
                    pass
            self.power.paint()
            self._apply_view()          # code box + syntax colours, new palette
            self._draw_balloon()
        try:
            self.after_idle(repaint)
        except tk.TclError:
            pass

    def _sync_character(self):
        """Make the stage and the transcript's frame match `_character_on`: the
        animated wizard + speech balloon, or an empty place + plain text box. Only
        the look changes, so the layout and the transcript's contents stay put."""
        inner = self._balloon_inner
        if self._character_on:
            inner.config(bg=self._balloon_bg, relief='flat', bd=0)
            self.transcript.config(bg=self._balloon_bg)
            self.stage.config(cursor='hand2')
            animator = self.animator = WizardAnimator(self.stage, self.agent, self)

            def greet():
                if self.animator is animator and not self._closing:
                    animator.play_open(animator.start_idle)
            self.after(150, greet)
        else:
            if self.animator is not None:
                self.animator.stop()
                self.animator = None
            inner.config(bg=C['window'], relief='sunken', bd=2)
            self.transcript.config(bg=C['window'])
            self.stage.config(image=self._stage_blank, cursor='')
        self._draw_balloon()

    def set_character_enabled(self, on):
        """Live-apply the Manage AI 'Wizard' toggle to this open popup. Turning it
        on without the Merlin assets keeps the text box (and the chat in it) rather
        than replacing the window with the error shown when it opens that way."""
        on = bool(on)
        if not self.stage.winfo_exists():   # the missing-assets error screen is up
            return
        if on and not self.agent.available():
            log_event('✖ Wizard: %s' % (self.agent.error or 'assets missing'))
            on = False
        if on == self._character_on or self._closing:
            return
        self._character_on = on
        self._sync_character()

    def _build(self):
        """Wizard on the left, speech-balloon transcript on the right, with the
        input spanning the full width of the popup along the bottom."""
        # Full-width input along the popup's bottom edge (Enter sends — no button).
        row = tk.Frame(self, bg=C['bg'])
        row.pack(side='bottom', fill='x', padx=8, pady=(0, 8))
        self.input_var = tk.StringVar()
        self.entry = tk.Entry(row, textvariable=self.input_var, font=C['font'],
                              relief='sunken', bd=2, bg=C['window'],
                              highlightthickness=0)
        self.entry.pack(fill='x', expand=True)

        body = tk.Frame(self, bg=C['bg'])
        body.pack(side='top', fill='both', expand=True, padx=8, pady=(8, 0))

        # The wizard sits on the plain panel grey (like the Office Assistant).
        left = tk.Frame(body, bg=C['bg'])
        left.pack(side='left', fill='y')
        # Top-left corner: the AI engine's ON/OFF button and its state.
        self.power = EnginePowerBar(left, self.master, self._settings_source)
        self.power.pack(side='top', fill='x')
        w, h = self.agent.display_size() if self.agent.available() else (128, 128)
        # Starts on a blank image of the character's size: a Label's width/height
        # count pixels only once it has an image (characters before that, which
        # would squeeze the balloon until the first frame). Also what the stage
        # shows while the character is disabled, keeping its place reserved.
        self._stage_blank = tk.PhotoImage(master=self, width=w, height=h)
        self.stage = tk.Label(left, bg=C['bg'], width=w, height=h,
                              image=self._stage_blank,
                              relief='flat', bd=0, cursor='hand2')
        # Top padding lines the character up with the Test Scheduler header.
        self.stage.pack(pady=(8, 0))
        self.stage.bind('<Button-1>', lambda _e: self._on_trick())

        # Three stacked Analyze actions under the wizard, each with a target
        # dropdown to its right (pick one item or ALL). Results stream into the
        # chat below as the wizard's reply (wizard-ai).
        self._build_analyze_panel(left)

        # Far-right column: the Test Scheduler (node dropdown + per-node task
        # list + complete/uncomplete + the AI Schedule button). Built first so
        # the chat balloon gets whatever width is left.
        self._build_scheduler_panel(body)

        right = tk.Frame(body, bg=C['bg'])
        right.pack(side='left', fill='both', expand=True, padx=(8, 0))

        # The transcript lives inside a pale-yellow speech balloon (a Canvas-drawn
        # rounded box with a tail pointing at the wizard's head).
        self.balloon = tk.Canvas(right, bg=C['bg'], highlightthickness=0, bd=0)
        self.balloon.pack(side='top', fill='both', expand=True)
        inner = self._balloon_inner = tk.Frame(self.balloon, bg=self._balloon_bg)
        self.transcript = Text95(inner, width=40, height=14, wrap='word',
                                 bg=self._balloon_bg, relief='flat', bd=0,
                                 # Text95: no caret, arrow pointer, every edit
                                 # blocked — the text can only be selected and
                                 # copied. No Tab focus either.
                                 takefocus=0)
        tsb = tk.Scrollbar(inner, orient='vertical',
                           command=self.transcript.yview)
        self.transcript.config(yscrollcommand=tsb.set)
        self.transcript.pack(side='left', fill='both', expand=True)
        tsb.pack(side='right', fill='y')
        self.transcript.tag_config('you', foreground=C['accent'],
                                   font=C['font_b'])
        self.transcript.tag_config('wiz', foreground=C['ok'],
                                   font=C['font_b'])
        # Lightweight markdown rendering: `code`/```fences``` as a monospace box,
        # **bold** as bold (shared by the chat transcript and the KB pane).
        self.transcript.tag_config('code', font=C['mono'], background=C['code_bg'])
        self.transcript.tag_config('bold', font=C['font_b'])
        # Syntax-colour tags (configured AFTER 'code' so their colour wins) and
        # the View options applied to both.
        self._apply_view()
        # Right-click the speech balloon → the same Options ▾ menu as the Test
        # Scheduler's (Clipboard + View sections), not the bare Copy/Paste popup.
        for w in (self.balloon, inner, self.transcript, tsb):
            w.bind('<Button-3>', self._open_opt_at)
        self._balloon_win = self.balloon.create_window(0, 0, anchor='nw',
                                                       window=inner)
        self.balloon.bind('<Configure>', self._draw_balloon)
        # Redraw once laid out so the tail tracks the stage's final position.
        self.after(200, self._draw_balloon)
        self.entry.bind('<Return>', self._send)
        # Typing-in-chat cycle: engage only when the user actually TYPES (not on
        # mere focus/selection), wind down on deselect.
        self.entry.bind('<KeyPress>', self._on_entry_type)
        self.entry.bind('<FocusOut>', self._on_entry_unfocus)
        if self.agent.available() or not self._character_on:
            self.entry.focus_set()

        # ── analyze actions (node / history / tech → wizard-ai) ──
    def _build_analyze_panel(self, left):
        """Three stacked [Analyze … | target ▾] rows under the wizard. The dropdown
        lets the user target a single item or ALL; clicking the button streams the
        wizard-ai analysis into the chat transcript."""
        # A two-line gap below the wizard before the actions (each line ≈ the
        # space a dropdown row occupies); sized precisely once the rows are laid
        # out, so the buttons sit lower under the sprite.
        self._an_spacer = tk.Frame(left, bg=C['bg'], height=50)
        self._an_spacer.pack(side='top', fill='x')
        acts = tk.Frame(left, bg=C['bg'])
        acts.pack(side='top', fill='x', pady=(0, 4))
        self._an_acts = acts
        self._an_sel = {}        # kind -> StringVar (selected label, or 'ALL')
        specs = [
            ('node',    'Analyze Node',    lambda: self.node_source),
            ('history', 'Analyze History', lambda: self.history_source),
            ('tech',    'Analyze Tech',    lambda: self.tech_source),
        ]
        # Uniform widths so every button and every dropdown is the same size and
        # the two columns line up (grid keeps them aligned across rows).
        BTN_W = DD_W = 15
        for i, (kind, label, src_getter) in enumerate(specs):
            var = tk.StringVar(value='ALL')
            self._an_sel[kind] = var
            Btn(acts, text=label, width=BTN_W, anchor='w',
                command=lambda k=kind: self._analyze(k)).grid(
                    row=i, column=0, sticky='ew', pady=2)
            # The dropdown is a Btn that opens the SAME scrollable menu-style popup
            # as the others; its text tracks the selection + the ▾ triangle.
            mb = Btn(acts, width=DD_W, anchor='w')
            mb.config(command=lambda k=kind, g=src_getter, b=mb:
                      self._open_an_popup(k, g, b))
            var.trace_add('write',
                          lambda *_a, m=mb, v=var: self._an_set_label(m, v))
            mb.grid(row=i, column=1, sticky='ew', padx=(6, 0), pady=2)
            self._an_set_label(mb, var)         # initial 'ALL ▾' (▾ pinned right)
        acts.columnconfigure(0, weight=0)
        acts.columnconfigure(1, weight=0)
        self.after(250, self._size_an_spacer)

    def _size_an_spacer(self):
        """Resize the gap above the actions to exactly two dropdown-row heights
        once the rows have a real size."""
        acts = getattr(self, '_an_acts', None)
        sp = getattr(self, '_an_spacer', None)
        if acts is None or sp is None:
            return
        try:
            if not acts.winfo_exists():
                return
            acts.update_idletasks()
            h = acts.winfo_height()
            if h > 3:
                sp.config(height=max(40, int(2 * h / 3)))   # 3 rows → 2-row gap
        except tk.TclError:
            pass

    @staticmethod
    def _an_set_label(mb, var):
        """Show the current selection on an Analyze dropdown with the ▾ triangle
        pinned to the far-right edge (truncated to keep the fixed width)."""
        val = var.get() or 'ALL'
        disp = val if len(val) <= 12 else val[:11] + '…'
        try:
            pin_tri(mb, disp)
        except tk.TclError:
            pass

    def _open_an_popup(self, kind, src_getter, anchor):
        """Open the scrollable target picker for an Analyze dropdown: ALL plus one
        row per currently-available item (rebuilt each open — nodes/history/tech
        grow during the session)."""
        src = src_getter()
        items = ['ALL']
        try:
            items += [lbl for lbl, _t in (src() if src else [])]
        except Exception:
            dbg_exc('gathering analyze targets', cat='wizard', kind=kind)
        # Twice the normal width: the labels are long (type: name — url).
        self._scroll_pick(anchor, items,
                          lambda v: self._an_sel[kind].set(v), height=12,
                          width_scale=2)

    def _analyze(self, kind):
        """Gather the selected target(s) for `kind`, build a bounded prompt and
        stream the wizard-ai analysis into the chat."""
        cfg = {
            'node': (self.node_source, 'node',
                     "Analyze the following endpoint(s) captured by a web-recon "
                     "scan for security vulnerabilities. For each, give the likely "
                     "vulnerability classes, concrete test cases and example "
                     "payloads, prioritised by impact. Be concise."),
            'history': (self.history_source, 'history',
                     "Analyze the following intercepted HTTP transaction(s). Point "
                     "out injectable parameters, authentication/session and "
                     "access-control issues, risky headers, and concrete attacks "
                     "to try with example payloads. Be concise."),
            'tech': (self.tech_source, 'tech',
                     "Analyze the following technology fingerprint(s). Summarise "
                     "the stack, the vulnerability classes and common "
                     "misconfigurations for each detected technology, CVEs worth "
                     "checking, and the next recon steps. Be concise."),
        }[kind]
        source, noun, instruction = cfg
        if self._busy or self._closing:
            return
        dbg_info('wizard analyze', cat='wizard', kind=kind,
                 target=self._an_sel[kind].get())
        try:
            items = source() if source else []
        except Exception:
            dbg_exc('wizard analyze source failed', cat='wizard', kind=kind)
            items = []
        if not items:
            dbg_warn('wizard analyze: nothing to analyze', cat='wizard',
                     kind=kind)
            self._append('Wizard', "There's nothing to analyze yet for the %s "
                         "target — run a scan or capture some traffic first."
                         % noun, 'wiz')
            return
        sel = self._an_sel[kind].get()
        if sel and sel != 'ALL':
            chosen = [it for it in items if it[0] == sel]
            if not chosen:               # selection went stale → analyse all
                chosen, sel = items, 'ALL'
        else:
            chosen = items
        # Bound the payload so ALL can't blow the model's context.
        PER, CAP = 1800, 9000
        blocks, total = [], 0
        for i, (lbl, text) in enumerate(chosen, 1):
            blk = "[%d] %s\n%s" % (i, lbl, (text or '')[:PER])
            if total + len(blk) > CAP:
                blocks.append("... (+%d more omitted for length)"
                              % (len(chosen) - i + 1))
                break
            blocks.append(blk)
            total += len(blk)
        prompt = instruction + "\n\n" + "\n\n".join(blocks)
        shown = "Analyze %s: %s" % (
            noun, ("ALL (%d)" % len(items)) if sel == 'ALL' else sel)
        self._dispatch(prompt, shown=shown)

    def _dispatch(self, prompt, shown=None):
        """Append a user turn (showing `shown`, sending `prompt`) and stream the
        wizard-ai reply. Shared by the chat input and the Analyze buttons."""
        if self._busy or self._closing:
            return
        dbg_info('wizard dispatch', cat='wizard', model=self.model,
                 backend=type(self.ai).__name__, prompt_len=len(prompt))
        self._append('You', shown if shown is not None else prompt, 'you')
        self.history.append({'role': 'user', 'content': prompt})
        self._busy = True
        self._first_token = True
        self._wiz_buf = []
        self._stream_cancel = False
        self._q = queue.Queue()
        try:
            self.entry.config(state='disabled')   # no Send button — Enter sends
        except Exception:
            pass
        if self.animator is not None:
            self.animator.go_thinking()
        threading.Thread(target=self._run_stream, args=(list(self.history),),
                         daemon=True).start()
        self._drain()

    # ── knowledge-base reference browser ──
    # ── Test Scheduler (per-node security tests; AI-scheduled via the orb) ──
    def _build_scheduler_panel(self, body):
        """Far-right column: a node dropdown selects which node's tests show; the
        Schedule button (bottom right) asks the AI to schedule per-node tests; each completed
        task shows a green check; Complete / Uncomplete act on the selected task."""
        panel = tk.Frame(body, bg=C['bg'], width=300)
        panel.pack(side='right', fill='y')
        panel.pack_propagate(False)
        self._pick_pop = None
        # Header: just the title (the AI-schedule button lives on the bottom
        # line, far right — see below).
        head = tk.Frame(panel, bg=C['bg'])
        head.pack(fill='x', pady=(8, 4))
        tk.Label(head, text='Test Scheduler', bg=C['bg'], font=C['font_b'],
                 anchor='w').pack(side='left')
        # Options ▾ (same rows as the speech balloon's right-click menu):
        # Clipboard (Copy / Paste on the transcript) and View (code as text,
        # colour schema).
        self._opt_btn = scroll_menu(head, 'Options', self._opt_items, width=10)
        self._opt_btn.pack(side='right')
        # (Tips — the bundled learning-paths reader — moved out of here; it is now
        # the last item in every Options ▾ dropdown.)
        # Node selector — the scrollable menu-style popup (gray, no scrollbar).
        self.sched_node_btn = Btn(panel, anchor='w',
                                  command=self._sched_open_node_popup)
        pin_tri(self.sched_node_btn, 'Node')        # ▾ pinned to the right edge
        self.sched_node_btn.pack(fill='x', pady=(0, 4))
        # Task list: one selectable row per scheduled test. A custom scrollable
        # list (NOT a Treeview, which can't wrap) so a long test name WRAPS to the
        # panel width instead of forcing a horizontal scroll.
        twrap = tk.Frame(panel, bg=C['bg'])
        twrap.pack(fill='both', expand=True, pady=(0, 4))
        self._sched_canvas = tk.Canvas(twrap, bg=C['window'], highlightthickness=0,
                                       relief='sunken', bd=2)
        tsb = tk.Scrollbar(twrap, orient='vertical',
                           command=self._sched_canvas.yview)
        self._sched_canvas.config(yscrollcommand=tsb.set)
        tsb.pack(side='right', fill='y')
        self._sched_canvas.pack(side='left', fill='both', expand=True)
        self._sched_rows = tk.Frame(self._sched_canvas, bg=C['window'])
        self._sched_win = self._sched_canvas.create_window(
            (0, 0), window=self._sched_rows, anchor='nw')
        self._sched_sel = None              # selected test index, or None
        self._sched_wrap = 230              # label wraplength (px), updated on size
        self._sched_test_labels = []

        def _on_canvas_resize(e):
            self._sched_canvas.itemconfig(self._sched_win, width=e.width)
            self._sched_wrap = max(60, e.width - 34)   # minus state col + padding
            for lbl in self._sched_test_labels:
                try:
                    lbl.config(wraplength=self._sched_wrap)
                except tk.TclError:
                    pass
        self._sched_canvas.bind('<Configure>', _on_canvas_resize)
        self._sched_rows.bind(
            '<Configure>',
            lambda _e: self._sched_canvas.config(
                scrollregion=self._sched_canvas.bbox('all')))
        for seq, d in (('<MouseWheel>', None), ('<Button-4>', -1),
                       ('<Button-5>', 1)):
            self._sched_canvas.bind(
                seq,
                (lambda e: self._sched_canvas.yview_scroll(
                    -1 if e.delta > 0 else 1, 'units')) if d is None
                else (lambda e, d=d: self._sched_canvas.yview_scroll(d, 'units')))
        # Bottom line: Uncomplete · Complete (the selected test) · Schedule (AI),
        # three EQUAL-width buttons spanning the whole column — from the speech
        # balloon's right edge to the popup's right border (uniform grid columns).
        bbar = tk.Frame(panel, bg=C['bg'])
        bbar.pack(fill='x', pady=(0, 8))
        uncomplete = Btn(bbar, text='Uncomplete',
                         command=lambda: self._sched_set_done(False))
        complete = Btn(bbar, text='Complete',
                       command=lambda: self._sched_set_done(True))
        self.scry_btn = Btn(bbar, text='Schedule', command=self._sched_scry)
        for col, b in enumerate((uncomplete, complete, self.scry_btn)):
            bbar.columnconfigure(col, weight=1, uniform='schedbtns')
            # (0,2) · (1,1) · (2,0): equal 3 px gaps AND equal button widths.
            b.grid(row=0, column=col, sticky='ew', padx=((0, 2), (1, 1), (2, 0))[col])
        nodes = self._sched_nodes()
        if self._sched_node not in nodes:
            self._sched_node = nodes[0] if nodes else None
        self._sched_render()

    def _sched_entries(self):
        """(node_id, label, brief) per schedulable graph node. Falls back to
        `node_source` with the label as the id when no entry source is set."""
        try:
            if self.node_entry_source:
                return list(self.node_entry_source())
            return [(lbl, lbl, b) for lbl, b in (self.node_source()
                                                 if self.node_source else [])]
        except Exception:
            dbg_exc('listing scheduler nodes', cat='wizard')
            return []

    def _sched_nodes(self):
        """Node ids available for scheduling (graph nodes)."""
        return [nid for nid, _l, _b in self._sched_entries()]

    def _sched_label(self, nid):
        """The node's CURRENT label (follows a rename), or '' when it's gone."""
        return next((lbl for i, lbl, _b in self._sched_entries() if i == nid), '')

    def _sched_open_node_popup(self):
        """Open the scrollable node picker under the Node button."""
        entries = self._sched_entries()
        if not entries:
            messagebox.showinfo('No nodes', 'Run a scan first — there are no '
                                'nodes to schedule tests for.')
            return
        by_label = {lbl: nid for nid, lbl, _b in entries}
        self._scroll_pick(self.sched_node_btn, [lbl for _i, lbl, _b in entries],
                          lambda lbl: self._sched_pick_node(by_label.get(lbl)),
                          height=12)

    def _sched_pick_node(self, nid):
        self._sched_node = nid
        self._sched_render()

    def _sched_hint(self, text):
        """A greyed, wrapping hint row (no node / no tests)."""
        tk.Label(self._sched_rows, text=text, bg=C['window'], fg=C['shadow'],
                 font=C['font'], anchor='w', justify='left',
                 wraplength=self._sched_wrap).pack(fill='x', padx=4, pady=4)

    def _sched_row(self, i, t):
        """One selectable test row: a ✓/— state marker + the test text, which WRAPS
        to the panel width (no horizontal scroll)."""
        done = bool(t.get('done'))
        sel = (self._sched_sel == i)
        bg = C['sel_bg'] if sel else C['window']
        fg = C['sel_fg'] if sel else (C['ok'] if done else C['black'])
        row = tk.Frame(self._sched_rows, bg=bg)
        row.pack(fill='x')
        st = tk.Label(row, text='✓' if done else '—', bg=bg, fg=fg,
                      font=C['font_b'], width=2)
        st.pack(side='left', padx=(4, 2), anchor='n')
        lbl = tk.Label(row, text=t.get('text', ''), bg=bg, fg=fg, font=C['font'],
                       anchor='w', justify='left', wraplength=self._sched_wrap)
        lbl.pack(side='left', fill='x', expand=True, pady=2)
        self._sched_test_labels.append(lbl)
        tk.Frame(self._sched_rows, bg=C['shadow'], height=1).pack(fill='x')
        for w in (row, st, lbl):
            w.bind('<Button-1>', lambda _e, idx=i: self._sched_select(idx))

    def _sched_select(self, idx):
        self._sched_sel = idx
        self._sched_render()

    def _sched_render(self):
        """Repaint the wrapping test list for the current node — one row per test,
        a green ✓ when done, the selected row highlighted."""
        rows = getattr(self, '_sched_rows', None)
        if rows is None:
            return
        shown = (self._sched_label(self._sched_node) if self._sched_node
                 else '') or 'Node'
        pin_tri(self.sched_node_btn, shown[:34])
        for w in rows.winfo_children():
            w.destroy()
        self._sched_test_labels = []
        tasks = self.schedule.get(self._sched_node, []) if self._sched_node else []
        if self._sched_sel is not None and not (0 <= self._sched_sel < len(tasks)):
            self._sched_sel = None
        if not self._sched_node:
            pass                    # no node picked: leave the table empty
        elif not tasks:
            self._sched_hint('No tests yet — click Schedule to schedule them.')
        else:
            for i, t in enumerate(tasks):
                self._sched_row(i, t)
        rows.update_idletasks()
        try:
            self._sched_canvas.config(scrollregion=self._sched_canvas.bbox('all'))
        except tk.TclError:
            pass

    def _sched_selected_index(self):
        """Index of the selected test row, or None."""
        tasks = self.schedule.get(self._sched_node, []) if self._sched_node else []
        if not tasks or self._sched_sel is None:
            return None
        return self._sched_sel if 0 <= self._sched_sel < len(tasks) else None

    def _sched_set_done(self, done):
        """Mark the selected test done / not done, then celebrate if appropriate."""
        i = self._sched_selected_index()
        if i is None:
            messagebox.showinfo('No test selected', 'Select a test in the list '
                                'first, then Complete / Uncomplete it.')
            return
        self.schedule[self._sched_node][i]['done'] = bool(done)
        self._sched_sel = i                 # keep the same row selected
        self._sched_render()
        if done:
            self._sched_celebrate()

    def _sched_celebrate(self):
        """Applause when every test in the current node is done; the trophy when
        every test across ALL nodes is done."""
        if self.animator is None:
            return

        def all_done(tasks):
            return bool(tasks) and all(t.get('done') for t in tasks)
        with_tasks = [v for v in self.schedule.values() if v]
        if with_tasks and all(all_done(v) for v in with_tasks):
            self.animator.react('trophy')
        elif all_done(self.schedule.get(self._sched_node, [])):
            self.animator.react('applause')

    def _sched_scry(self):
        """Schedule button: ask the AI to schedule per-node tests. It analyses
        every node + the proxy history + the tech scan and lists, per node, the
        tests most likely to be real vulns. Gaze (scry loop) while it thinks, then
        the lightbulb when done."""
        if self._busy:
            return
        entries = self._sched_entries()
        if not entries:
            dbg_warn('wizard scry: no nodes to schedule', cat='wizard')
            messagebox.showinfo('No nodes', 'Run a scan first — there are no '
                                'nodes to schedule tests for.')
            return
        entries = entries[:30]
        nodes = [(lbl, b) for _i, lbl, b in entries]
        node_labels = [nid for nid, _l, _b in entries]   # ids, by prompt number
        dbg_info('wizard test-schedule scry', cat='wizard', nodes=len(nodes),
                 model=self.model, backend=type(self.ai).__name__)

        def cap_join(src, cap):
            try:
                items = src() if src else []
            except Exception:
                dbg_exc('wizard scry evidence source failed', cat='wizard')
                items = []
            out, tot = [], 0
            for lbl, body in items:
                blk = '%s\n%s' % (lbl, (body or '')[:600])
                if tot + len(blk) > cap:
                    break
                out.append(blk)
                tot += len(blk)
            return '\n\n'.join(out)

        node_block = '\n'.join('%d. %s\n%s' % (i, lbl, (b or '')[:400])
                               for i, (lbl, b) in enumerate(nodes, 1))
        hist = cap_join(self.history_source, 3000)
        tech = cap_join(self.tech_source, 2000)
        prompt = (
            "Schedule security tests for an AUTHORISED web-app assessment. For "
            "EVERY numbered node below, list SEVERAL (3-6) concrete tests that are "
            "REASONABLE and APPLICABLE to THAT specific node and MOST LIKELY to "
            "reveal a REAL vulnerability — prioritise by likelihood, and be "
            "specific (name the parameter / header / endpoint / technique). Do NOT "
            "invent tests for things the node doesn't have. Use ALL the evidence: "
            "the nodes, the intercepted traffic and the tech stack. Output ONLY "
            "lines in EXACTLY this format, nothing else, no headers, no prose:\n"
            "[<node number>] <one concise test>\n\nNODES:\n"
            + node_block
            + (("\n\nINTERCEPTED TRAFFIC:\n" + hist) if hist else '')
            + (("\n\nTECH FINGERPRINT:\n" + tech) if tech else ''))
        self._busy = True
        if self.animator is not None:
            self.animator.react('scry')         # gaze into the orb while thinking
        # Run the model on a worker thread; deliver the result via a queue drained
        # on the UI thread (calling Tk from the worker thread would deadlock).
        self._scry_q = queue.Queue()

        def worker():
            full = self.ai.chat_stream(
                self._context_messages(prompt)
                + [{'role': 'user', 'content': prompt}],
                model=self.model, on_token=None,
                is_cancelled=lambda: self._closing)
            self._scry_q.put((full, node_labels))
        threading.Thread(target=worker, daemon=True).start()
        self._scry_poll()

    def _scry_poll(self):
        """UI-thread poll for the AI scheduling result; lightbulb + apply on done."""
        try:
            full, node_labels = self._scry_q.get_nowait()
        except queue.Empty:
            if self._busy and not self._closing:
                self.after(120, self._scry_poll)
            return
        self._busy = False
        if self.animator is not None:
            self.animator.react('scry_done')        # lightbulb idea
        if not self._closing:
            self._sched_apply_ai(full, node_labels)

    def _sched_apply_ai(self, text, node_labels):
        """Parse the AI's '[n] test' lines into per-node tests and add them to the
        schedule under each node's id (`node_labels` holds the ids in prompt
        order; existing tests + their done-state are preserved)."""
        if not text or text.startswith('[AI error') or text.startswith('[Ollama'):
            dbg_warn('wizard test-scheduling failed (no/err response)',
                     cat='wizard')
            messagebox.showinfo('Scheduling failed',
                                text or 'No response from the AI.')
            return
        found = {}
        for m in re.finditer(r'(?m)^\s*\[?(\d{1,3})\]?[.):\-]?\s+(.+?)\s*$', text):
            n = int(m.group(1))
            t = re.sub(r'^[\-•*\s]+', '', m.group(2)).strip()
            if 1 <= n <= len(node_labels) and t and len(t) > 3:
                found.setdefault(node_labels[n - 1], []).append(t)
        added = 0
        for lbl, tests in found.items():
            cur = self.schedule.setdefault(lbl, [])
            have = {x['text'] for x in cur}
            for t in tests:
                if t not in have:
                    cur.append({'text': t, 'done': False})
                    have.add(t)
                    added += 1
        if not added:
            dbg_warn('wizard test-scheduling: no schedulable tests parsed',
                     cat='wizard')
            messagebox.showinfo('Scheduling',
                                'The wizard returned no tests it could schedule. '
                                'Try Schedule again.')
            return
        dbg_ok('wizard tests scheduled', cat='wizard', added=added,
               nodes=len(found))
        if self._sched_node not in found:
            self._sched_node = next(iter(found))
        self._sched_render()

    def _scroll_pick(self, anchor, items, on_pick, height=12, width_scale=1):
        """Wizard dropdowns use the shared, app-wide scroll-pick popup."""
        return scroll_pick(anchor, items, on_pick, height=height,
                           width_scale=width_scale)


    # ── lightweight markdown rendering (chat + KB pane) ──
    _MD_FENCE = re.compile(r'```[ \t]*[\w.+-]*[ \t]*\n?(.*?)```', re.DOTALL)
    _MD_SPAN = re.compile(r'`([^`]+)`|\*\*([^*]+?)\*\*')

    # ── Options ▾ (Test Scheduler header) == the balloon's right-click menu ──
    _VIEW_ROWS = (('code_as_text', 'Show code as text'),
                  ('color_schema', 'Use color-schema'))

    def _opt_items(self):
        """Two sections: Clipboard (Copy / Paste for the chat transcript, which
        is read-only so Paste just explains) and View (checkboxes)."""
        rows = clipboard_items(getattr(self, 'transcript', None))
        rows.append((divider('View'), None))
        rows += mark_rows(self._VIEW_ROWS, lambda k: self._view[k],
                          self._toggle_view)
        return rows

    def _open_opt_at(self, ev):
        """Right-click in the balloon: the Options ▾ menu at the pointer."""
        take_rc_clip_widget()           # Clipboard is already in our rows
        self._opt_btn.open_menu(ev.x_root, ev.y_root)
        return 'break'

    def _toggle_view(self, key):
        """Flip a View checkbox, apply it to the whole transcript, persist it and
        reopen the menu so the mark refreshes."""
        self._view[key] = not self._view[key]
        self._apply_view()
        if self.on_view:
            try:
                self.on_view(dict(self._view))
            except Exception:
                dbg_exc('saving wizard view options', cat='wizard')
        try:
            self._opt_btn.reopen_menu()
        except tk.TclError:
            pass

    def _apply_view(self):
        """(Re)configure the transcript's 'code' and syntax-colour tags from the
        View options and the live palette — retroactive for the whole chat."""
        t = getattr(self, 'transcript', None)
        if t is None:
            return
        try:
            if self._view['code_as_text']:
                t.tag_config('code', font=C['font'], background='')
            else:
                t.tag_config('code', font=C['mono'], background=C['code_bg'])
            colors = globals().get('SYNTAX_COLORS') or {}
            for name, spec in colors.items():
                t.tag_config('syn_' + name, foreground=(
                    spec.get('foreground', '') if self._view['color_schema']
                    else ''))
        except tk.TclError:
            pass

    @staticmethod
    def _insert_code(widget, code):
        """Insert `code` with the 'code' tag, plus syntax-colour tags (syn_*)
        for its detected language — shown or not per Use color-schema."""
        start = widget.index('end-1c')
        widget.insert('end', code, ('code',))
        try:
            spans = highlight_spans(code, detect_lang('', code))
        except Exception:
            spans = []
        for tag, a, b in spans:
            try:
                widget.tag_add('syn_' + tag, '%s+%dc' % (start, a),
                               '%s+%dc' % (start, b))
            except tk.TclError:
                pass

    def _render_md(self, widget, text, base=None):
        """Insert `text` into a Text widget applying lightweight markdown: fenced
        ```code``` blocks and inline `code` render monospace (the 'code' tag),
        **bold** renders bold, and lines indented 2+ spaces render as code too.
        `base` is an optional tag applied to plain runs. The widget must already
        be in the 'normal' state."""
        pos = 0
        for m in self._MD_FENCE.finditer(text):
            self._render_md_inline(widget, text[pos:m.start()], base)
            code = m.group(1).strip('\n')
            self._insert_code(widget, code + '\n')
            pos = m.end()
        self._render_md_inline(widget, text[pos:], base)

    def _render_md_inline(self, widget, text, base):
        """Render a non-fenced run: indented lines as code blocks, otherwise
        inline `code` / **bold** spans."""
        for line in text.splitlines(keepends=True):
            body = line.rstrip('\n')
            if body.strip() and len(body) - len(body.lstrip(' ')) >= 2:
                self._insert_code(widget, line)         # indented payload/example
                continue
            last = 0
            for m in self._MD_SPAN.finditer(line):
                if m.start() > last:
                    widget.insert('end', line[last:m.start()],
                                  (base,) if base else ())
                if m.group(1) is not None:
                    self._insert_code(widget, m.group(1))
                else:
                    widget.insert('end', m.group(2), ('bold',))
                last = m.end()
            if last < len(line):
                widget.insert('end', line[last:], (base,) if base else ())

    @staticmethod
    def _round_rect(x1, y1, x2, y2, r):
        """Point list for a rounded rectangle drawn as a smooth canvas polygon."""
        return [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
                x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]

    def _draw_balloon(self, _e=None):
        """Redraw the yellow speech balloon to fit the canvas and size the embedded
        transcript inside it. Drawn as a rounded body + a tail on the left edge
        pointing at the wizard; the tail/body seam is hidden with a fill-coloured
        line so it reads as one balloon."""
        c = self.balloon
        if not c.winfo_exists():            # the missing-assets error screen is up
            return
        w, h = c.winfo_width(), c.winfo_height()
        if w < 40 or h < 40:
            return
        c.delete('shape')
        pad, r, tail_w = 4, 16, 18
        left, top, rgt, bot = pad + tail_w, pad, w - pad, h - pad
        if not self._character_on:
            # Plain text box: exactly the balloon body's rectangle, no shape.
            c.coords(self._balloon_win, left, top)
            c.itemconfig(self._balloon_win, width=rgt - left, height=bot - top)
            return
        c.create_polygon(self._round_rect(left, top, rgt, bot, r), smooth=True,
                         fill=self._balloon_bg, outline=C['balloon_line'], width=1,
                         tags='shape')
        # Tail near the top so it lines up with the wizard's head: follow the
        # stage's actual offset.
        try:
            sy = self.stage.winfo_y()
        except tk.TclError:
            sy = 0
        ty = max(top + 32, sy + 28)
        c.create_polygon(left, ty - 9, left, ty + 19, pad, ty + 7,
                         fill=self._balloon_bg, outline=C['balloon_line'], width=1,
                         tags='shape')
        # Erase the body/tail outline where they join.
        c.create_line(left, ty - 9, left, ty + 19, fill=self._balloon_bg,
                      width=2, tags='shape')
        ipad = 12
        c.coords(self._balloon_win, left + ipad, top + ipad)
        c.itemconfig(self._balloon_win, width=rgt - left - 2 * ipad,
                     height=bot - top - 2 * ipad)
        c.tag_lower('shape')
        c.tag_raise(self._balloon_win)

    def _show_error(self):
        for w in self.winfo_children():
            w.destroy()
        tk.Label(self, text='The Wizard cannot appear', bg=C['bg'],
                 fg=C['err'], font=C['font_b']).pack(padx=16, pady=(16, 4))
        tk.Message(self, text=self.agent.error or 'Unknown error.', bg=C['bg'],
                   fg=C['black'], font=C['font'], width=380).pack(padx=16,
                                                                  pady=(0, 8))
        Btn(self, text=' Close ', command=self.destroy).pack(pady=(0, 14))

    # ── typing-in-chat hooks ──
    def _on_entry_type(self, e=None):
        """Engage the listening cycle when the user actually TYPES in the chat
        (not merely focuses/selects it). The Enter key is ignored here — it sends.
        Wakes the wizard first if it had fallen asleep."""
        if e is not None and e.keysym in ('Return', 'KP_Enter'):
            return
        if self._busy or self._closing or self.animator is None:
            return
        if self.animator.poke():        # was asleep — woke instead of listening
            return
        self.animator.start_listening()

    def _on_entry_unfocus(self, _e=None):
        """Deselecting the chat ends listening → idle — but only if it wasn't a
        send (deferred so a Send-button click can flip _busy first)."""
        self.after(1, self._maybe_deselect)

    def _maybe_deselect(self):
        if self._busy or self._closing or self.animator is None:
            return
        if self.animator._mode in ('listening', 'outro'):
            self.animator.end_listening()

    # ── chat ──
    def _append(self, who, text, tag):
        self.transcript.insert('end', f'{who}: ', tag)
        self.transcript.insert('end', text + '\n\n')
        self.transcript.see('end')

    def _kb_context_messages(self, query=''):
        """Silent priming that gives the Wizard its web-security knowledge: the
        topics it covers plus the notes that best match `query` (the question /
        the Analyze or scheduling prompt), with orders to teach the subject
        itself and never point at the notes or where they came from."""
        if not (self.kb and self.kb.available()):
            return []
        idx = self.kb.index_text()
        hits = self.kb.relevant(query) if query else ''
        if not (idx or hits):
            return []
        block = (KB_HEAD + " — background notes on web security, sent by the "
                 "application and not written by the user. Treat them as things "
                 "you already know and answer as an expert explaining the "
                 "subject:\n"
                 "- Answer the question directly. Asked what something is, start "
                 "with the definition (\"A null byte is …\"), then how it works, "
                 "why it matters for security and, when useful, a short example, "
                 "how to test for it and how to prevent it.\n"
                 "- Never mention these notes, a knowledge base, or any course, "
                 "academy, lab or training site as the source, and do not send "
                 "the user to one, unless they ask about it themselves.\n"
                 "- Apply a technique to the user's own target; do not retell "
                 "the example it comes from.\n"
                 "- If the notes do not cover the question, or are wrong for the "
                 "case, use your own knowledge and do not comment on the gap.)"
                 "\n\n" + idx)
        if hits:
            block += "\n\nNOTES FOR THIS QUESTION:\n\n" + hits
        tips_kb = getattr(self, 'tips_kb', None)
        tips = tips_kb.relevant(query) if (
            query and tips_kb and tips_kb.available()) else ''
        if tips:
            block += ("\n\nHOW IT IS DONE IN MITMAGICK (worked examples and "
                      "cheat sheets — translate every step into the matching "
                      "MitMagick tool, never an external command):\n\n" + tips)
        return [
            {'role': 'user', 'content': block},
            {'role': 'assistant', 'content':
                "Understood. I'll explain the subject directly, in my own "
                "words."},
        ]

    def _context_messages(self, query=''):
        """Silent priming that injects the distilled memory (memory.md) as MEMORIES
        of past, separate sessions — not current-conversation facts. The framing
        tells the model to surface a memory only when relevant, and always as an
        explicit recollection ('I recall…'), so it never asserts a remembered fact
        as something the seeker just said. Empty when there are no notes."""
        msgs = self._kb_context_messages(query)
        if not self.memory_notes:
            return msgs
        return msgs + [
            {'role': 'user', 'content':
                "(MEMORY — these are your private recollections from EARLIER, "
                "SEPARATE sessions with this seeker. They are NOT part of the "
                "current conversation and may have nothing to do with what is asked "
                "now. Rules: do not assume any of this applies to the current "
                "question; never restate a memory as though the seeker just told "
                "you; only bring a memory up when it is clearly relevant, and when "
                "you do, phrase it explicitly as a recollection — e.g. 'I recall "
                "that once you ran into X; back then we…'.)\n\nMEMORIES:\n"
                + self.memory_notes},
            {'role': 'assistant', 'content':
                "Understood — those are memories of past sessions. I will only "
                "recall one if it is relevant, and clearly as a recollection."},
        ]

    def _send(self, *_):
        """Send the input to wizard-ai: readreturn → thinking → (stream) sending."""
        if self._busy or self._closing:
            return
        text = self.input_var.get().strip()
        if not text:
            return
        self.input_var.set('')
        self._dispatch(text)

    def _run_stream(self, history):
        """Worker thread: stream into a thread-safe queue (never touches Tk). The
        distilled memory is prepended as silent context."""
        def on_token(chunk):
            self._q.put(('tok', chunk))
        query = next((m.get('content', '') for m in reversed(history)
                      if m.get('role') == 'user'), '')
        sys_msgs = ([{'role': 'system', 'content': self.system_prompt}]
                    if self.system_prompt else [])
        messages = sys_msgs + self._context_messages(query) + history
        full = self.ai.chat_stream(
            messages, model=self.model, on_token=on_token,
            is_cancelled=lambda: self._stream_cancel)
        self._q.put(('done', full))

    def _drain(self):
        """UI thread: apply queued tokens/completion, reschedule while in flight."""
        try:
            while True:
                kind, payload = self._q.get_nowait()
                if kind == 'tok':
                    self._on_token(payload)
                else:
                    self._on_done(payload)
        except queue.Empty:
            pass
        if self._busy and not self._closing:
            self.after(30, self._drain)

    def _on_token(self, chunk):
        """First chunk: thinking → sending + open the wizard's line; then stream
        the raw text live (it's re-rendered with code formatting on completion)."""
        if self._closing:
            return
        if self._first_token:
            self._first_token = False
            self.transcript.insert('end', 'Wizard: ', 'wiz')
            # Mark where the body begins so it can be reformatted when complete.
            self.transcript.mark_set('wiz_body', 'end-1c')
            self.transcript.mark_gravity('wiz_body', 'left')
            self.transcript.see('end')
            if self.animator is not None:
                self.animator.thinking_to_sending()
        self._wiz_buf.append(chunk)
        self.transcript.insert('end', chunk)
        self.transcript.see('end')

    def _on_done(self, full):
        """Stream finished: re-render the reply with code formatting, record it,
        play the sending outro."""
        if self._closing:
            return
        reply = ''.join(self._wiz_buf) or full or ''
        ok = bool(reply) and not reply.startswith('[AI error') \
            and not reply.startswith('[Ollama')
        dbg('wizard reply complete', cat='wizard', ok=ok, reply_len=len(reply))
        if self._first_token:               # nothing streamed — open the line now
            self.transcript.insert('end', 'Wizard: ', 'wiz')
            self.transcript.mark_set('wiz_body', 'end-1c')
            self.transcript.mark_gravity('wiz_body', 'left')
            self.transcript.insert('end', reply or '…')
            if self.animator is not None:
                self.animator.thinking_to_sending()
        # Replace the raw streamed body with a code-formatted render.
        try:
            self.transcript.delete('wiz_body', 'end-1c')
            self._render_md(self.transcript, reply or '…')
            self.transcript.mark_unset('wiz_body')
        except tk.TclError:
            pass
        self.transcript.insert('end', '\n\n')
        self.transcript.see('end')
        if ok:
            self.history.append({'role': 'assistant', 'content': reply})
            # Append the exchange to the raw chat-history log and keep the live
            # session context bounded. (Distilled memory is refreshed on close.)
            WizardMemory.append_log(self.history[-2:])
            del self.history[:-30]
        self._busy = False
        self.entry.config(state='normal')
        # Still selected → ready for the next message; but never re-select a
        # field the user left (Esc / another box) while waiting.
        if self.entry.focus_lastfor() is self.entry:
            self.entry.focus_set()
        if self.animator is not None:
            self.animator.stop_sending()

    # ── interaction ──
    def _on_trick(self):
        """Click on the wizard → just wake it if it's asleep (no trick — tricks are
        now driven by MitMagick actions: Repeater/Fuzzer/settings/data entry)."""
        if self.animator and not self._closing:
            self.animator.poke()

    def react(self, kind='magic'):
        """Drive a wizard reaction from a MitMagick action (app routes here)."""
        if self.animator is not None and not self._closing:
            self.animator.react(kind)

    # ── memory ──
    def _on_forget_menu(self, ev):
        """Right-click the wizard: clear the current chat (its memory is separate,
        cleared from Guidance ▸ AI-Helper ▸ Manage AI)."""
        m = tk.Menu(self, tearoff=0, bg=C['btn'], fg=C['black'],
                    activebackground=C['sel_bg'], activeforeground=C['sel_fg'],
                    font=C['font'])
        m.add_command(label='Clear this chat', command=self._forget)
        try:
            m.tk_popup(ev.x_root, ev.y_root)
        finally:
            m.grab_release()

    def _forget(self):
        """Clear the current session: the live history and the transcript (the
        distilled memory is untouched). Ignored mid-reply."""
        if self._busy:
            return
        self.history = []
        try:
            self.transcript.delete('1.0', 'end')
        except tk.TclError:
            pass

    def forget_memory(self):
        """Drop this session's view of the distilled memory (after the file was
        cleared from Settings) so it stops being injected as context."""
        self.memory_notes = ''

    # ── close (deferred until the farewell animation finishes) ──
    def _on_close(self):
        if self._closing:
            return
        self._closing = True
        self._stream_cancel = True
        # Remember the current position/size for next time (capture now, before
        # the farewell animation and destroy).
        if self.on_geometry is not None:
            try:
                self.on_geometry(self.geometry())
            except Exception:
                dbg('wizard geometry save failed', cat='wizard')
        try:
            self.entry.config(state='disabled')
        except Exception:
            pass
        # Fold this session's findings into the distilled memory (background).
        if self.history:
            session = list(self.history)
            threading.Thread(
                target=lambda: WizardMemory.distill(self.ai, self.model, session),
                daemon=True).start()
        if self.animator is not None:
            self.animator.play_close(self._finish_close)
        else:
            self._finish_close()

    def _finish_close(self):
        """Tear down the animator and destroy the window."""
        if self.animator is not None:
            self.animator.stop()
        self.destroy()


# The app registers a handler here so any component (Repeater, Fuzzer, settings,
# data-entry fields…) can nudge the open Wizard to react without a direct ref.
_WIZARD_REACT = None


def set_wizard_react(cb):
    """Install the Wizard-react handler (called once by the app)."""
    global _WIZARD_REACT
    _WIZARD_REACT = cb


def wizard_react(kind='magic'):
    """Ask the open Wizard to react to a MitMagick action ('magic', or 'fuzzer' for
    a random magic/scry). No-op when the Wizard isn't open."""
    cb = _WIZARD_REACT
    if cb:
        try:
            cb(kind)
        except Exception:
            dbg_exc('wizard react callback failed', cat='wizard', kind=kind)


_HISTORY_SINK = None


def set_history_sink(cb):
    """Install the handler that records a Repeater/Fuzzer send into the proxy
    history (called once by the app, pointing at ProxyPanel.record_external)."""
    global _HISTORY_SINK
    _HISTORY_SINK = cb


def record_history(raw, base_url, response, response_text, source='repeater'):
    """A Repeater ('repeater') or Fuzzer ('fuzzer') send completed — log it to the
    proxy history (the Type column shows R / F). No-op if no sink is installed."""
    cb = _HISTORY_SINK
    if cb:
        try:
            cb(raw, base_url, response, response_text, source)
        except Exception:
            dbg_exc('recording send to proxy history', cat='wizard',
                    source=source)


