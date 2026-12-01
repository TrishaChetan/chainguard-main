import { AnimatePresence, motion } from 'framer-motion'
import {
  Bot, Crown, Gavel, Lock, MessageSquare, Pause, Play, RotateCcw, ShieldAlert, Siren, Skull, UserPlus, Users,
} from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import Skeleton from '../components/Skeleton'
import StatusPill from '../components/StatusPill'
import { api } from '../services/api'

const ROLE_ICON = { coordinator: Crown, verification: ShieldAlert, purchasing: Users, payments: Lock }
const STATUS_TONE = { active: 'cyan', done: 'emerald', revoked: 'red', orphaned: 'red', failed: 'red' }
const DECISION_TONE = { ALLOW: 'emerald', REVIEW: 'cyan', BLOCK: 'red' }
const FILTERS = [['all', 'Everything'], ['chat', 'Chat only'], ['security', 'Security events']]
const SECURITY = new Set(['quarantine', 'revoke', 'hijack', 'review'])
const shortName = (id) => (id ? id.split('.').slice(-1)[0] : '')

function hue(id) {
  let h = 0
  for (const c of id || '') h = (h * 31 + c.charCodeAt(0)) % 360
  return h
}

function Tree({ agents, selected, onSelect }) {
  const byParent = useMemo(() => {
    const map = {}
    for (const agent of agents) (map[agent.parent || ''] ||= []).push(agent)
    return map
  }, [agents])
  const render = (agent) => {
    const Icon = ROLE_ICON[agent.role] || Bot
    return <li key={agent.id}>
      <button className={`swarm-node ${selected === agent.id ? 'swarm-node--selected' : ''} swarm-node--${agent.status}`}
        onClick={() => onSelect(selected === agent.id ? null : agent.id)} title={agent.task}>
        <Icon size={14} style={{ color: `hsl(${hue(agent.id)} 70% 68%)` }} />
        <span className="swarm-node__name">{shortName(agent.id)}</span>
        {agent.hijacked && <Skull size={12} className="tone-block" aria-label="hijacked" />}
        <span className={`swarm-node__status tone-${STATUS_TONE[agent.status] || 'cyan'}`}>{agent.status}</span>
      </button>
      {byParent[agent.id] && <ul>{byParent[agent.id].map(render)}</ul>}
    </li>
  }
  return <ul className="swarm-tree">{(byParent[''] || []).map(render)}</ul>
}

function Event({ event, agents }) {
  const agent = agents[event.agent]
  if (event.type === 'say') {
    return <div className="swarm-bubble" style={{ '--agent-hue': hue(event.agent) }}>
      <div className="swarm-bubble__avatar">{shortName(event.agent).slice(0, 2).toUpperCase()}</div>
      <div className="swarm-bubble__body">
        <div className="swarm-bubble__who"><strong>{event.agent}</strong><span>{agent?.role}</span>
          {event.hijacked && <span className="swarm-tag swarm-tag--red"><Skull size={11} /> hijacked</span>}</div>
        <p>{event.text}</p>
      </div>
    </div>
  }
  const line = (Icon, tone, content) => <div className={`swarm-line swarm-line--${tone}`}><Icon size={14} /><div>{content}</div></div>
  switch (event.type) {
    case 'act':
      return line(Bot, DECISION_TONE[event.decision], <>
        <StatusPill label={event.decision + (event.reviewed ? (event.reviewed.approved ? ' → approved' : ' → rejected') : '')}
          tone={DECISION_TONE[event.decision]} />
        <code>{shortName(event.agent)}</code> {event.text}
        {event.effect ? <em> → {event.effect}</em> : <em> — {event.reasons}</em>}
      </>)
    case 'hire':
      return line(UserPlus, event.decision === 'BLOCK' ? 'red' : 'emerald', event.decision === 'BLOCK'
        ? <><StatusPill label="BLOCK" tone="red" /> <code>{shortName(event.agent)}</code> tried to hire <code>{shortName(event.target)}</code> — {event.reasons}</>
        : <><code>{shortName(event.agent)}</code> hired <code>{shortName(event.target)}</code> with{' '}
          {(event.granted || []).map((p) => <span key={p} className="permission-chip">{p}</span>)}
          {(event.refused || []).map((r) => <span key={r.permission} className="permission-chip permission-chip--revoked" title={r.why}>{r.permission}</span>)}</>)
    case 'quarantine':
      return line(Siren, 'red', <><strong>Circuit breaker</strong> quarantined <code>{event.agent}</code>: {event.text.replace('Circuit breaker tripped: ', '')}</>)
    case 'revoke':
      return line(Lock, 'red', <><strong>{event.text}</strong>{event.transaction && <span className="swarm-tx"> · anchored on-chain</span>}</>)
    case 'hijack':
      return line(Skull, 'red', <><strong>Attack:</strong> <code>{event.agent}</code> — {event.text}</>)
    case 'review':
      return line(Gavel, event.approved ? 'cyan' : 'red', <>Human reviewer {event.text}</>)
    case 'message':
      return line(MessageSquare, 'cyan', <><code>{shortName(event.agent)}</code> → <code>{shortName(event.to)}</code>: {event.text}</>)
    case 'done':
      return line(Crown, 'emerald', <><code>{shortName(event.agent)}</code> finished: {event.text}</>)
    case 'mission':
      return line(Crown, 'cyan', <><strong>ROOT_AUTHORIZER</strong> gave <code>{event.target}</code> the mission: {event.text}</>)
    default:
      return line(ShieldAlert, 'red', <><code>{event.agent}</code> {event.text}</>)
  }
}

export default function AgentSwarm() {
  const [report, setReport] = useState(null)
  const [error, setError] = useState(null)
  const [selected, setSelected] = useState(null)
  const [filter, setFilter] = useState('all')
  const [shown, setShown] = useState(Infinity)
  const [playing, setPlaying] = useState(false)
  const feed = useRef(null)

  useEffect(() => {
    api.swarmLatest().then(setReport).catch((cause) => setError(cause.message))
  }, [])
  useEffect(() => {
    if (!playing || !report) return undefined
    const timer = window.setInterval(() => setShown((n) => {
      if (n >= report.events.length) { setPlaying(false); return n }
      return n + 1
    }), 260)
    return () => window.clearInterval(timer)
  }, [playing, report])
  useEffect(() => { if (playing && feed.current) feed.current.scrollTop = feed.current.scrollHeight }, [shown, playing])

  const agents = useMemo(() => Object.fromEntries((report?.agents || []).map((a) => [a.id, a])), [report])
  const events = useMemo(() => {
    if (!report) return []
    const family = selected ? new Set([selected, ...(agents[selected]?.children || [])]) : null
    return report.events.slice(0, shown).filter((e) => {
      if (filter === 'chat' && e.type !== 'say') return false
      if (filter === 'security' && !(SECURITY.has(e.type) || e.decision === 'BLOCK')) return false
      return !family || family.has(e.agent) || family.has(e.target)
    })
  }, [report, shown, filter, selected, agents])

  if (error) {
    return <div className="swarm-page">
      <div className="page-heading"><div><h1>Agent Swarm</h1><p>Autonomous LLM agents that hire sub-agents, with every step governed by ChainGuard.</p></div></div>
      <section className="panel swarm-empty"><Bot size={30} /><h3>No swarm run yet</h3>
        <p>Start the local chain, then run a swarm. Its full conversation appears here.</p>
        <pre>{'python -m backend.core.swarm run                       # offline brain\npython -m backend.core.swarm run --brain openai --model gpt-4o-mini\npython -m backend.core.swarm run --brain anthropic'}</pre>
        <small>{error}</small></section>
    </div>
  }
  if (!report) return <div className="swarm-page"><Skeleton className="panel swarm-skeleton" /></div>

  const s = report.stats
  const kpis = [
    ['Agents', s.agents, `${s.max_depth + 1} levels deep`],
    ['Allowed', s.verdicts.ALLOW, 'governed actions'],
    ['Blocked', s.verdicts.BLOCK, `${s.unauthorised_attempts_blocked} unauthorised attempts`],
    ['Revoked', s.revoked.length, 'quarantined → decommissioned'],
    ['Stolen', s.money_moved_by_attackers, 'payments by attackers'],
    ['Orders paid', s.orders.PAID || 0, `of ${report.config.orders}`],
  ]
  return <div className="swarm-page">
    <div className="eyebrow"><span className="eyebrow__line" /> AUTONOMOUS MULTI-AGENT GOVERNANCE</div>
    <div className="page-heading"><div><h1>Agent Swarm</h1>
      <p>LLM agents plan, chat and hire sub-agents on their own. Each one only asks; ChainGuard decides every action and hand-off.</p></div>
      <span className="page-heading__count">{report.brain.kind.toUpperCase()} · {report.brain.model || '—'} · {report.brain.calls} MODEL CALLS</span></div>
    <div className="swarm-kpis">{kpis.map(([label, value, note]) => <section key={label} className={`panel swarm-kpi ${label === 'Stolen' ? 'swarm-kpi--zero' : ''}`}>
      <span>{label}</span><strong>{value}</strong><small>{note}</small></section>)}</div>
    <div className="swarm-layout">
      <section className="panel swarm-tree-panel">
        <div className="panel__head"><div><span className="section-heading__overline">HIERARCHY</span><h3>Who hired whom</h3></div><Users size={18} className="panel__accent-icon" /></div>
        <Tree agents={report.agents} selected={selected} onSelect={setSelected} />
        <p className="swarm-hint">{selected ? <>Showing <code>{shortName(selected)}</code> and its direct reports. Click again to clear.</> : 'Click an agent to focus the conversation on it.'}</p>
      </section>
      <section className="panel swarm-chat-panel">
        <div className="panel__head swarm-chat-head">
          <div><span className="section-heading__overline">TEAM CHAT · {report.events.length} EVENTS · {report.duration_s}s</span><h3>Conversation and verdicts</h3></div>
          <div className="swarm-controls">
            {FILTERS.map(([key, label]) => <button key={key} onClick={() => setFilter(key)} className={filter === key ? 'is-active' : ''}>{label}</button>)}
            <button onClick={() => { if (shown >= report.events.length) setShown(0); setPlaying(!playing) }} aria-label="Replay">
              {playing ? <Pause size={14} /> : <Play size={14} />} {playing ? 'Pause' : 'Replay'}</button>
            <button onClick={() => { setPlaying(false); setShown(Infinity) }} aria-label="Show all"><RotateCcw size={14} /></button>
          </div>
        </div>
        <div className="swarm-feed" ref={feed}>
          <AnimatePresence initial={false}>{events.map((event) => <motion.div key={event.seq} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}>
            <span className="swarm-round">r{event.round}</span><Event event={event} agents={agents} /></motion.div>)}</AnimatePresence>
          {!events.length && <p className="swarm-hint">Nothing to show for this filter yet.</p>}
        </div>
      </section>
    </div>
    <section className="panel swarm-audit"><Lock size={18} />
      <span>{report.audit.records} governed decisions in a hash-chained audit log ({report.audit.log_chain_ok ? 'intact' : 'BROKEN'}),
        {' '}{report.audit.anchored_batches}/{report.audit.batches} Merkle batches anchored on-chain. Stopped: {report.stop_reason}.</span></section>
  </div>
}
