(() => {
  const canvas = document.getElementById('progressChart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const points = JSON.parse(canvas.dataset.points || '[]');
  if (!points.length) {
    ctx.fillStyle = '#888';
    ctx.fillText('Добавьте записи прогресса для отображения графика.', 20, 30);
    return;
  }

  const vals = points.map((p) => Number(p.strength || 0));
  const max = Math.max(...vals, 1);
  const w = canvas.width;
  const h = canvas.height;

  ctx.clearRect(0, 0, w, h);
  ctx.strokeStyle = '#ffd000';
  ctx.lineWidth = 2;
  ctx.beginPath();
  vals.forEach((v, i) => {
    const x = 40 + (i * (w - 60)) / Math.max(vals.length - 1, 1);
    const y = h - 30 - ((h - 60) * v) / max;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
    ctx.fillStyle = '#ffd000';
    ctx.beginPath();
    ctx.arc(x, y, 3, 0, Math.PI * 2);
    ctx.fill();
    ctx.beginPath();
    if (i > 0) {
      const prevX = 40 + ((i - 1) * (w - 60)) / Math.max(vals.length - 1, 1);
      const prevY = h - 30 - ((h - 60) * vals[i - 1]) / max;
      ctx.moveTo(prevX, prevY);
      ctx.lineTo(x, y);
      ctx.stroke();
      ctx.beginPath();
    }
  });

  ctx.fillStyle = '#aaa';
  ctx.fillText('График силы (рабочий вес)', 16, 16);
})();
