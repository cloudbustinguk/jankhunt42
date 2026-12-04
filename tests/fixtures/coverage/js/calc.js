"use strict";
function tested(x) {
  let y = x + 1;
  y *= 2; // jh-added
  y += 5; // jh-added
  return y;
}
function untested(x) {
  let y = x - 1;
  y *= 3; // jh-added
  y += 7; // jh-added
  return y;
}
module.exports = { tested, untested };
