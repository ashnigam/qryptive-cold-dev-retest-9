exports.clamp = (n, lo, hi) => Math.min(Math.max(n, lo), hi);
exports.money = (cents) => (cents / 100).toFixed(2);
