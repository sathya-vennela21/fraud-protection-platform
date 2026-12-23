// Tokens are kept in component memory; never URLs, localStorage, export or fixtures.
export const validAccessToken = value => /^[A-Za-z0-9_-]{43,128}$/.test(value)
export function requestHeaders(token, json = false) {
  return {...(json ? {'Content-Type':'application/json'} : {}), ...(token ? {'Authorization':'Bearer '+token} : {})}
}
