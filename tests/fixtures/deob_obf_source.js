function greet(name, times) {
  var parts = [];
  for (var i = 0; i < times; i++) { parts.push('Hello, ' + name + ' #' + (i + 1)); }
  return parts.join(' | ');
}
class Vault {
  constructor(secret) { this.secret = secret; this.tries = 0; }
  check(guess) { this.tries++; return guess === this.secret ? 'granted' : 'denied: "' + guess + '"'; }
}
const v = new Vault('s3cr3t-π-value');
console.log(greet('world', 3));
console.log(v.check('nope'), v.check('s3cr3t-π-value'), v.tries);
console.log(JSON.stringify({ path: '/api/v1/users', method: 'POST', flag: true, n: 42 * 7 }));
console.log(['alpha', 'beta', 'gamma'].map(function (s) { return s.toUpperCase(); }).join(','));
var total = 0x10 + 25; console.log('total=' + total, 'tab\there', "it's");
