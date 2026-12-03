import React, { useEffect, useRef, useState, useMemo } from 'react';
import { Terminal, ChevronDown, ChevronUp, Copy, Check, Trash2 } from 'lucide-react';
import { Switch } from './ui/switch';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import { cn } from '@/lib/utils';

export interface TerminalLog {
  timestamp?: string;
  level?: string;
  message?: string;
  msg?: string;
  stage?: string;
}

interface LiveTerminalProps {
  logs: TerminalLog[] | string[];
  isOpen?: boolean;
  isConnected?: boolean;
  onToggle?: () => void;
  onClear?: () => void;
  defaultCollapsed?: boolean;
}

export const LiveTerminal: React.FC<LiveTerminalProps> = ({
  logs,
  isOpen = true,
  isConnected = true,
  onToggle,
  onClear,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const [autoScroll, setAutoScroll] = useState<boolean>(true);
  const [copied, setCopied] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState<number>(300);

  useEffect(() => {
    if (autoScroll && isOpen && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [logs.length, autoScroll, isOpen]);

  const handleCopyLogs = () => {
    const text = logs
      .map((l) => {
        if (typeof l === 'string') return l;
        const ts = l.timestamp ? `[${l.timestamp}] ` : '';
        const lvl = l.level ? `[${l.level.toUpperCase()}] ` : '';
        const msg = l.message || l.msg || '';
        return `${ts}${lvl}${msg}`;
      })
      .join('\n');

    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const visibleLogs = useMemo(() => {
    return logs.length > visibleLimit ? logs.slice(logs.length - visibleLimit) : logs;
  }, [logs, visibleLimit]);

  const latestLine = useMemo(() => {
    if (logs.length === 0) return 'Standby — Security engine connected';
    const last = logs[logs.length - 1];
    if (typeof last === 'string') return last;
    return last.message || last.msg || 'Standby';
  }, [logs]);

  const formatLogLine = (log: TerminalLog | string) => {
    let msg = '';
    let level = '';
    let timestamp = '';

    if (typeof log === 'string') {
      msg = log;
    } else {
      msg = log.message || log.msg || '';
      level = log.level || '';
      timestamp = log.timestamp || '';
    }

    const upper = msg.toUpperCase();

    if (upper.includes('CRITICAL') || upper.includes('ERROR') || upper.includes('FAIL') || level === 'ERROR') {
      return (
        <span className="text-rose-400 font-bold">
          {timestamp && <span className="text-slate-500 mr-2">[{timestamp}]</span>}
          {level && <span className="text-rose-300 font-mono mr-1">[{level}]</span>}
          {msg}
        </span>
      );
    }

    if (upper.includes('WARN') || upper.includes('WARNING') || level === 'WARN') {
      return (
        <span className="text-amber-400">
          {timestamp && <span className="text-slate-500 mr-2">[{timestamp}]</span>}
          {level && <span className="text-amber-300 font-mono mr-1">[{level}]</span>}
          {msg}
        </span>
      );
    }

    if (upper.includes('SUCCESS') || upper.includes('PASS') || upper.includes('VERIFIED') || upper.includes('COMPLETED')) {
      return (
        <span className="text-emerald-400 font-bold">
          {timestamp && <span className="text-slate-500 mr-2">[{timestamp}]</span>}
          {level && <span className="text-emerald-300 font-mono mr-1">[{level}]</span>}
          {msg}
        </span>
      );
    }

    if (upper.includes('SAST') || upper.includes('AST') || level === 'SAST') {
      return (
        <span className="text-cyan-400">
          {timestamp && <span className="text-slate-500 mr-2">[{timestamp}]</span>}
          {level && <span className="text-cyan-300 font-mono mr-1">[{level}]</span>}
          {msg}
        </span>
      );
    }

    if (upper.includes('DAST') || upper.includes('PROBE') || level === 'DAST') {
      return (
        <span className="text-purple-400">
          {timestamp && <span className="text-slate-500 mr-2">[{timestamp}]</span>}
          {level && <span className="text-purple-300 font-mono mr-1">[{level}]</span>}
          {msg}
        </span>
      );
    }

    return (
      <span className="text-slate-300">
        {timestamp && <span className="text-slate-500 mr-2">[{timestamp}]</span>}
        {level && <span className="text-slate-400 font-mono mr-1">[{level}]</span>}
        {msg}
      </span>
    );
  };

  return (
    <div className="rounded-3xl border border-slate-800 bg-[#090D16] text-slate-200 overflow-hidden shadow-2xl transition-all">
      {/* Dock Bar */}
      <div className="px-4 py-2.5 bg-slate-950 border-b border-slate-800/80 flex items-center justify-between gap-3 text-xs min-h-[46px]">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={isOpen}
          className="flex items-center gap-2.5 min-w-0 flex-1 text-left cursor-pointer group"
        >
          {/* Mac-style traffic dots */}
          <div className="flex items-center gap-1.5 shrink-0" aria-hidden="true">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-500/80 group-hover:bg-rose-500 transition-colors" />
            <span className="w-2.5 h-2.5 rounded-full bg-amber-500/80 group-hover:bg-amber-500 transition-colors" />
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500/80 group-hover:bg-emerald-500 transition-colors" />
          </div>

          <div className="flex items-center gap-2 min-w-0">
            <Terminal className="w-3.5 h-3.5 text-dex-blue shrink-0" />
            <span className="font-bold text-slate-200 truncate">
              Live DevOps Security Stream
            </span>
            <Badge
              variant="outline"
              className={cn(
                'text-[10px] font-mono font-bold px-1.5 py-0.2 shrink-0 hidden sm:inline-flex',
                isConnected
                  ? 'border-emerald-500/30 text-emerald-400 bg-emerald-500/10'
                  : 'border-amber-500/30 text-amber-400 bg-amber-500/10'
              )}
            >
              {isConnected ? 'SSE Live' : 'Reconnecting'}
            </Badge>
          </div>

          {!isOpen && (
            <span className="text-[11px] text-slate-400 font-mono truncate hidden md:inline ml-2 pl-3 border-l border-slate-800">
              {latestLine}
            </span>
          )}
        </button>

        {/* Right Tools */}
        <div className="flex items-center gap-2 shrink-0">
          {isOpen && (
            <div className="hidden sm:flex items-center gap-1.5 mr-2">
              <span className="text-[11px] text-slate-400 font-medium">Auto-scroll</span>
              <Switch
                checked={autoScroll}
                onCheckedChange={setAutoScroll}
                className="scale-75"
              />
            </div>
          )}

          <button
            type="button"
            onClick={handleCopyLogs}
            disabled={logs.length === 0}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 text-xs transition cursor-pointer"
            title="Copy stream logs"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
          </button>

          {onClear && (
            <button
              type="button"
              onClick={onClear}
              disabled={logs.length === 0}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 text-xs transition cursor-pointer"
              title="Clear terminal logs"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          )}

          {onToggle && (
            <button
              type="button"
              onClick={onToggle}
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800 text-xs transition cursor-pointer"
            >
              {isOpen ? <ChevronDown className="w-4 h-4" /> : <ChevronUp className="w-4 h-4" />}
            </button>
          )}
        </div>
      </div>

      {/* Terminal Viewport */}
      {isOpen && (
        <div
          ref={containerRef}
          className="p-4 max-h-[320px] overflow-y-auto font-mono text-[11px] leading-relaxed space-y-1 bg-[#090D16] select-text"
        >
          {visibleLogs.length === 0 ? (
            <div className="text-slate-500 py-6 text-center">
              Awaiting telemetry events from security scanner &amp; AST remediation engine...
            </div>
          ) : (
            visibleLogs.map((log, idx) => (
              <div key={idx} className="hover:bg-slate-900/60 px-1.5 py-0.5 rounded transition-colors flex items-start">
                <span className="text-slate-600 select-none mr-2 w-6 text-right shrink-0">{idx + 1}</span>
                <span className="break-all">{formatLogLine(log)}</span>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};

export default LiveTerminal;
