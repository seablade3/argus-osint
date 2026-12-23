export function Radar({ active = false }: { active?: boolean }) {
  const ticks = Array.from({ length: 48 }, (_, i) => i);
  const blips = [
    { angle: 28, r: 118, tone: 'orange', size: 4.5 },
    { angle: 64, r: 68, tone: 'cyan', size: 3.2 },
    { angle: 112, r: 146, tone: 'pink', size: 3.8 },
    { angle: 148, r: 96, tone: 'cyan', size: 2.8 },
    { angle: 188, r: 132, tone: 'lime', size: 3.4 },
    { angle: 224, r: 62, tone: 'orange', size: 3 },
    { angle: 252, r: 156, tone: 'pink', size: 3.2 },
    { angle: 302, r: 106, tone: 'cyan', size: 4 },
    { angle: 334, r: 74, tone: 'lime', size: 2.8 },
  ];
  const colors: Record<string, string> = { orange: '#ff6534', cyan: '#61e3d2', pink: '#ff9bb5', lime: '#c7f36a' };
  const c = 230;
  return (
    <div className={`radar-stage ${active ? 'is-active' : ''}`} aria-hidden="true">
      <div className="radar-frame">
        <div className="radar-sweep" />
        <svg viewBox="0 0 460 460" className="radar-svg">
          <defs>
            <radialGradient id="radar-glow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#ff6534" stopOpacity="0.16" />
              <stop offset="55%" stopColor="#ff6534" stopOpacity="0.04" />
              <stop offset="100%" stopColor="#ff6534" stopOpacity="0" />
            </radialGradient>
          </defs>
          <circle cx={c} cy={c} r="176" fill="url(#radar-glow)" />
          {[54, 96, 138, 176].map((r) => (
            <circle key={r} cx={c} cy={c} r={r} fill="none" stroke="rgba(237,231,218,0.13)" strokeWidth="1" />
          ))}
          <circle cx={c} cy={c} r="176" fill="none" stroke="rgba(237,231,218,0.28)" strokeWidth="1" strokeDasharray="2 7" />
          <line x1={c} y1="38" x2={c} y2="422" stroke="rgba(237,231,218,0.10)" />
          <line x1="38" y1={c} x2="422" y2={c} stroke="rgba(237,231,218,0.10)" />
          <line x1="105" y1="105" x2="355" y2="355" stroke="rgba(237,231,218,0.055)" />
          <line x1="355" y1="105" x2="105" y2="355" stroke="rgba(237,231,218,0.055)" />
          {ticks.map((i) => {
            const a = (i / ticks.length) * Math.PI * 2;
            const outer = 188;
            const inner = i % 4 === 0 ? 178 : 183;
            return (
              <line key={i}
                x1={c + Math.cos(a) * inner} y1={c + Math.sin(a) * inner}
                x2={c + Math.cos(a) * outer} y2={c + Math.sin(a) * outer}
                stroke={i % 4 === 0 ? 'rgba(237,231,218,0.55)' : 'rgba(237,231,218,0.22)'} strokeWidth="1" />
            );
          })}
          {blips.map((b, i) => {
            const a = (b.angle * Math.PI) / 180;
            const x = c + Math.cos(a) * b.r;
            const y = c + Math.sin(a) * b.r;
            return (
              <g key={i} className={`radar-blip blip-${i}`}>
                <circle cx={x} cy={y} r={b.size * 3.4} fill={colors[b.tone]} opacity="0.13" />
                <circle cx={x} cy={y} r={b.size} fill={colors[b.tone]} />
              </g>
            );
          })}
          <circle cx={c} cy={c} r="5" fill="#ff6534" />
          <circle cx={c} cy={c} r="12" fill="none" stroke="#ff6534" strokeOpacity="0.5" strokeWidth="1" />
          <text x={c} y="29" textAnchor="middle" className="radar-axis">000°</text>
          <text x="434" y={c + 3} textAnchor="end" className="radar-axis">090°</text>
          <text x={c} y="440" textAnchor="middle" className="radar-axis">180°</text>
          <text x="26" y={c + 3} className="radar-axis">270°</text>
        </svg>
      </div>
      <div className="radar-chip chip-1"><i className="dot-pink" />IDENTITY <b>07</b></div>
      <div className="radar-chip chip-2"><i className="dot-cyan" />INFRASTRUCTURE <b>12</b></div>
      <div className="radar-chip chip-3"><i className="dot-orange" />EXPOSURE <b>03</b></div>
      <div className="radar-chip chip-4"><i className="dot-lime" />PUBLIC RECORD <b>09</b></div>
      <div className="radar-caption">PASSIVE ARRAY <span>//</span> 360°</div>
    </div>
  );
}
