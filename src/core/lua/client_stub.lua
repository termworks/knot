-- knot.lua: cross-process client for a live `knot daemon`.
-- Wire: 4-byte big-endian length-prefixed JSON over $XDG_RUNTIME_DIR/knot/knot.sock.
-- Usage:
--   local knot = load(src)(my_transport)
--   local k = knot.connect()
--   for _, peer in ipairs(k.peers()) do print(peer.name, peer.overlay_ipv4) end

local transport = ...

local HOSTS = { "knot", "oslo", "hexe", "term", "magi", "trek" }
local MAX_FRAME = 4 * 1024 * 1024

local function host_uid()
  for _, name in ipairs(HOSTS) do
    local h = _G[name]
    if h and h.uid ~= nil then
      local u = type(h.uid) == "function" and h.uid() or h.uid
      if u ~= nil then return tostring(u) end
    end
  end
  local env_uid = os.getenv("UID")
  if env_uid and env_uid:match("^%d+$") then return env_uid end
  return nil
end

if not transport then
  for _, name in ipairs(HOSTS) do
    local h = _G[name]
    if h and h.stream then transport = h.stream; break end
  end
  transport = transport or _G.__stream
end

local M = { _NAME = "knot", _VERSION = 1 }

local function default_socket_path()
  local env_sock = os.getenv("KNOT_SOCKET")
  if env_sock and #env_sock > 0 then return env_sock end
  local xdg = os.getenv("XDG_RUNTIME_DIR")
  if xdg and #xdg > 0 then return xdg:gsub("/+$", "") .. "/knot/knot.sock" end
  local uid = host_uid()
  if not uid then return nil end
  return "/tmp/knot-" .. uid .. "/knot.sock"
end

local ESCAPES = {
  ['"'] = '\\"', ['\\'] = '\\\\', ['\b'] = '\\b',
  ['\f'] = '\\f', ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t',
}

local function json_escape(s)
  return '"' .. s:gsub('[%c"\\]', function(c)
    return ESCAPES[c] or string.format('\\u%04x', c:byte())
  end) .. '"'
end

local function is_list(t)
  local n = 0
  for _ in pairs(t) do n = n + 1 end
  return n == #t
end

local function encode_value(v, depth)
  depth = (depth or 0) + 1
  if depth > 24 then error("knot: value nested too deeply to send", 0) end
  local t = type(v)
  if v == nil then return "null" end
  if t == "boolean" then return v and "true" or "false" end
  if t == "number" then
    if v ~= v or v == math.huge or v == -math.huge then
      error("knot: " .. tostring(v) .. " cannot be sent", 0)
    end
    return (math.type and math.type(v) == "integer") and string.format("%d", v) or tostring(v)
  end
  if t == "string" then return json_escape(v) end
  if t ~= "table" then error("knot: cannot send a " .. t, 0) end
  local parts = {}
  if is_list(v) then
    for i = 1, #v do parts[i] = encode_value(v[i], depth) end
    return "[" .. table.concat(parts, ",") .. "]"
  end
  for k, val in pairs(v) do
    parts[#parts + 1] = json_escape(tostring(k)) .. ":" .. encode_value(val, depth)
  end
  return "{" .. table.concat(parts, ",") .. "}"
end

local function decode_json(str)
  local pos = 1
  local len = #str
  local depth = 0
  local MAX_DEPTH = 32

  local function skip_ws()
    while pos <= len do
      local c = str:byte(pos)
      if c == 32 or c == 9 or c == 10 or c == 13 then pos = pos + 1 else break end
    end
  end

  local parse_val

  local function parse_str()
    pos = pos + 1
    local out = {}
    while pos <= len do
      local c = str:sub(pos, pos)
      if c == '"' then pos = pos + 1; return table.concat(out) end
      if c == '\\' then
        pos = pos + 1
        local e = str:sub(pos, pos)
        if e == 'n' then out[#out + 1] = '\n'
        elseif e == 'r' then out[#out + 1] = '\r'
        elseif e == 't' then out[#out + 1] = '\t'
        elseif e == 'b' then out[#out + 1] = '\b'
        elseif e == 'f' then out[#out + 1] = '\f'
        elseif e == 'u' then
          local hex = str:sub(pos + 1, pos + 4)
          pos = pos + 4
          local code = tonumber(hex, 16) or error("bad \\u escape")
          out[#out + 1] = (code < 256) and string.char(code)
            or (utf8 and utf8.char(code) or "?")
        else out[#out + 1] = e end
      else
        out[#out + 1] = c
      end
      pos = pos + 1
    end
    error("unterminated json string")
  end

  local function parse_arr()
    depth = depth + 1
    if depth > MAX_DEPTH then error("json nesting depth exceeded") end
    pos = pos + 1
    local arr = {}
    skip_ws()
    if str:sub(pos, pos) == ']' then pos = pos + 1; depth = depth - 1; return arr end
    while pos <= len do
      arr[#arr + 1] = parse_val()
      skip_ws()
      local c = str:sub(pos, pos)
      if c == ']' then pos = pos + 1; depth = depth - 1; return arr end
      if c == ',' then pos = pos + 1 else error("expected ',' or ']'") end
    end
    error("unterminated json array")
  end

  local function parse_obj()
    depth = depth + 1
    if depth > MAX_DEPTH then error("json nesting depth exceeded") end
    pos = pos + 1
    local obj = {}
    skip_ws()
    if str:sub(pos, pos) == '}' then pos = pos + 1; depth = depth - 1; return obj end
    while pos <= len do
      skip_ws()
      local k = parse_str()
      skip_ws()
      if str:sub(pos, pos) ~= ':' then error("expected ':'") end
      pos = pos + 1
      obj[k] = parse_val()
      skip_ws()
      local c = str:sub(pos, pos)
      if c == '}' then pos = pos + 1; depth = depth - 1; return obj end
      if c == ',' then pos = pos + 1 else error("expected ',' or '}'") end
    end
    error("unterminated json object")
  end

  parse_val = function()
    skip_ws()
    local c = str:sub(pos, pos)
    if c == '"' then return parse_str() end
    if c == '[' then return parse_arr() end
    if c == '{' then return parse_obj() end
    if str:sub(pos, pos + 3) == "true" then pos = pos + 4; return true end
    if str:sub(pos, pos + 4) == "false" then pos = pos + 5; return false end
    if str:sub(pos, pos + 3) == "null" then pos = pos + 4; return nil end
    local num = str:match("^-?%d+%.?%d*[eE]?[+-]?%d*", pos)
    if num and #num > 0 then pos = pos + #num; return tonumber(num) end
    error("invalid json at " .. tostring(pos))
  end

  return parse_val()
end

local function frame(body)
  local n = #body
  return string.char(
    math.floor(n / 16777216) % 256,
    math.floor(n / 65536) % 256,
    math.floor(n / 256) % 256,
    n % 256
  ) .. body
end

local function be32(s)
  return s:byte(1) * 16777216 + s:byte(2) * 65536 + s:byte(3) * 256 + s:byte(4)
end

local function exactly(handle, n)
  local parts, have = {}, 0
  while have < n do
    local chunk, why = handle:recv(n - have)
    if not chunk then return nil, why end
    if #chunk == 0 then return nil, "knot closed the connection" end
    parts[#parts + 1] = chunk
    have = have + #chunk
  end
  return table.concat(parts)
end

local function send_request(sock_path, req_json, timeout_ms)
  if type(sock_path) ~= "string" or #sock_path == 0 or sock_path:find("\0", 1, true) then
    return nil, "invalid knot socket path"
  end
  if type(req_json) ~= "string" or req_json:find("\0", 1, true) then
    return nil, "invalid knot rpc payload"
  end
  local self_sock = _G.knot and _G.knot.__self_socket
  if self_sock and sock_path == self_sock then
    return nil, "refusing to connect to own socket"
  end

  if transport and type(transport.connect) == "function" then
    local handle, why = transport.connect(sock_path, timeout_ms)
    if not handle then return nil, why end
    local sent, err = handle:send(frame(req_json))
    if not sent then handle:close(); return nil, err end
    local head, herr = exactly(handle, 4)
    if not head then handle:close(); return nil, herr end
    local len = be32(head)
    if len > MAX_FRAME then handle:close(); return nil, "reply frame exceeds 4 MiB" end
    local body, berr = exactly(handle, len)
    handle:close()
    if not body then return nil, berr end
    return body
  end

  if _G.oslo and type(_G.oslo.run) == "function" then
    local res = _G.oslo.run({ "knot", "_rpc", "--socket", sock_path, req_json, capture = true })
    if type(res) == "table" and (res.out or res.stdout) then return res.out or res.stdout end
    if type(res) == "string" then return res end
  end
  local function shell_quote(s)
    return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
  end
  local cmd = "knot _rpc --socket " .. shell_quote(sock_path) .. " " .. shell_quote(req_json)
  local fh = io.popen(cmd, "r")
  if not fh then return nil, "no transport available" end
  local out = fh:read("*a")
  fh:close()
  return out
end

function M.where(opts)
  if type(opts) == "table" then return opts.path or opts.socket or default_socket_path() end
  if type(opts) == "string" and #opts > 0 then return opts end
  return default_socket_path()
end

function M.sockets(opts)
  return { M.where(opts) }
end

function M.connect(opts)
  opts = type(opts) == "table" and opts or {}
  local sock_path = opts.path or opts.socket or default_socket_path()
  local timeout_ms = opts.timeout_ms

  local function rpc(verb, ...)
    local args = { ... }
    local req = '{"call":' .. json_escape(verb) .. ',"args":' .. encode_value(args) .. '}'
    local raw, why = send_request(sock_path, req, timeout_ms)
    if not raw then
      return nil, why or "no response"
    end
    local ok_dec, resp = pcall(decode_json, raw)
    if not ok_dec or type(resp) ~= "table" then
      return nil, "knot.live." .. verb .. " bad reply: " .. tostring(resp)
    end
    if not resp.ok then
      return nil, resp.error or "knot refused the call"
    end
    local n = resp.n or (resp.result and #resp.result or 0)
    return table.unpack(resp.result or {}, 1, n)
  end

  return setmetatable({
    socket = sock_path,
    path = sock_path,
    call = function(_, verb, ...) return rpc(verb, ...) end,
    close = function() return true end,
    verbs = function() return rpc("verbs") end,
    client = function() return rpc("client") end,
    session = function() return rpc("session") end,
    status = function() return rpc("status") end,
    id = function() return rpc("id") end,
    peers = function() return rpc("peers") end,
    peer = function(name) return rpc("peer", name) end,
    routes = function() return rpc("routes") end,
    tunnels = function() return rpc("tunnels") end,
    tools = function() return rpc("tools") end,
  }, {
    __index = function(_, key)
      return function(...) return rpc(key, ...) end
    end,
  })
end

function M.fetch(where, verb, ...)
  if type(verb) ~= "string" then return nil, "fetch needs a verb" end
  local k = M.connect(where)
  return k:call(verb, ...)
end

return M
