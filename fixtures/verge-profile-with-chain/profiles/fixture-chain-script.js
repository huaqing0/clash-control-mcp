// Verge Profile Script (fixture)
// This file must be fingerprinted by raw content, NOT parsed as YAML.
function main(config) {
  if (!config.rules) {
    config.rules = [];
  }
  config.rules.unshift('DOMAIN-SUFFIX,script.example.invalid,Proxy');
  return config;
}
