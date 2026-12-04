const KIND = 2
function summarise(items, taxRate) {
  let total = 0;
  let count = 0;
  for (const item of items) {
    if (item.quantity > 0 && item.price > 0) {
      total += item.quantity * item.price;
      count += item.quantity;
    }
  }
  const tax = Math.round(total * taxRate * 100) / 100;
  return { total: total + tax, count: count, tax: tax, average: count ? total / count : 0 };
}
module.exports = { KIND, summariseInvoices: summarise };
