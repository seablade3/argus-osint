interface Props {
  score: number;
  size?: number;
}

export function ScoreGauge({ score, size = 92 }: Props) {
  const value = Math.max(0, Math.min(100, Math.round(score)));
  const r = 39;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - value / 100);
  const color = value >= 70 ? '#ff5c5c' : value >= 40 ? '#ff9f43' : value >= 18 ? '#ffd166' : '#61e3d2';
  return (
    <svg className="score-gauge" width={size} height={size} viewBox="0 0 96 96" role="img" aria-label={`Exposure score ${value} out of 100`}>
      <circle cx="48" cy="48" r={r} fill="none" stroke="rgba(237,231,218,0.10)" strokeWidth="5" />
      <circle cx="48" cy="48" r={r} fill="none" stroke="rgba(237,231,218,0.06)" strokeWidth="1" strokeDasharray="1 5" />
      <circle
        cx="48" cy="48" r={r} fill="none" stroke={color} strokeWidth="5" strokeLinecap="round"
        strokeDasharray={c} strokeDashoffset={offset} transform="rotate(-90 48 48)"
        style={{ transition: 'stroke-dashoffset 700ms cubic-bezier(.2,.7,.2,1), stroke 500ms ease', filter: `drop-shadow(0 0 6px ${color}55)` }}
      />
      <text x="48" y="50" textAnchor="middle" className="gauge-number" fill="#f0eadc" style={{ fontFamily: "'Instrument Serif', Georgia, serif", fontSize: 30 }}>{value}</text>
      <text x="48" y="65" textAnchor="middle" fill="#8e8a7e" style={{ fontFamily: "'IBM Plex Mono', monospace", fontSize: 7, letterSpacing: '0.12em' }}>OF 100</text>
    </svg>
  );
}
