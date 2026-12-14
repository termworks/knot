-- knot.lua: cross-process client for a live `knot daemon` (lua-config-api Part 2)
-- Wire: 4-byte big-endian length-prefixed JSON over $XDG_RUNTIME_DIR/knot/knot.sock.
-- Usage:
--   local knot = require("knot").connect()
--   for _, peer in ipairs(knot.peers()) do print(peer.name, peer.overlay_ipv4) end

local M = {}

local function default_socket_path()
  local env_sock = os.getenv("KNOT_SOCKET")
  if env_sock and #env_sock > 0 then return env_sock end
  local xdg = os.getenv("XDG_RUNTIME_DIR")
  if xdg and #xdg > 0 then return xdg .. "/knot/knot.sock" end
  return "/run/knot/knot.sock"
end

local function json_escape(s)
  return '"' .. s:gsub('\\', '\\\\'):gsub('"', '\\"'):gsub('\n', '\\n'):gsub('\r', '\\r'):gsub('\t', '\\t') .. '"'
end

local function encode_value(v)
  local t = type(v)
  if v == nil then return "null" end
  if t == "boolean" then return v and "true" or "false" end
  if t == "number" then return tostring(v) end
  if t == "string" then return json_escape(v) end
  if t == "table" then
    local parts = {}
    if #v > 0 then
      for i = 1, #v do parts[i] = encode_value(v[i]) end
      return "[" .. table.concat(parts, ",") .. "]"
    end
    for k, val in pairs(v) do
      parts[#parts + 1] = json_escape(tostring(k)) .. ":" .. encode_value(val)
    end
    return "{" .. table.concat(parts, ",") .. "}"
  end
  return "null"
end

-- Minimal pure-Lua JSON decoder for knot.live responses.
local function decode_json(str)
  local pos = 1
  local len = #str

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
        else out[#out + 1] = e end
      else
        out[#out + 1] = c
      end
      pos = pos + 1
    end
    error("unterminated json string")
  end

  local function parse_arr()
    pos = pos + 1
    local arr = {}
    skip_ws()
    if str:sub(pos, pos) == ']' then pos = pos + 1; return arr end
    while pos <= len do
      arr[#arr + 1] = parse_val()
      skip_ws()
      local c = str:sub(pos, pos)
      if c == ']' then pos = pos + 1; return arr end
      if c == ',' then pos = pos + 1 else error("expected ',' or ']'") end
    end
    error("unterminated json array")
  end

  local function parse_obj()
    pos = pos + 1
    local obj = {}
    skip_ws()
    if str:sub(pos, pos) == '}' then pos = pos + 1; return obj end
    while pos <= len do
      skip_ws()
      local k = parse_str()
      skip_ws()
      if str:sub(pos, pos) ~= ':' then error("expected ':'") end
      pos = pos + 1
      obj[k] = parse_val()
      skip_ws()
      local c = str:sub(pos, pos)
      if c == '}' then pos = pos + 1; return obj end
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
    if num then pos = pos + #num; return tonumber(num) end
    error("invalid json at " .. tostring(pos))
  end

  return parse_val()
end

-- Transport: uses oslo.run (argv, no shell) inside oslo, or io.popen in standard Lua.
local function send_request(sock_path, req_json)
  if _G.oslo and type(_G.oslo.run) == "function" then
    local res = _G.oslo.run({ "knot", "_rpc", "--socket", sock_path, req_json, capture = true })
    if type(res) == "table" and (res.out or res.stdout) then return res.out or res.stdout end
    if type(res) == "string" then return res end
  end
  local cmd = "knot _rpc --socket " .. string.format("%q", sock_path) .. " " .. string.format("%q", req_json)
  local fh = assert(io.popen(cmd, "r"))
  local out = fh:read("*a")
  fh:close()
  return out
end

function M.connect(opts)
  opts = opts or {}
  local sock_path = opts.socket or default_socket_path()

  local function rpc(verb, arg)
    local req
    if arg ~= nil then
      req = '{"call":' .. json_escape(verb) .. ',"arg":' .. encode_value(arg) .. '}'
    else
      req = '{"call":' .. json_escape(verb) .. '}'
    end
    local raw = send_request(sock_path, req)
    local resp = decode_json(raw)
    if not resp or not resp.ok then
      error("knot.live." .. verb .. " failed: " .. tostring(resp and resp.error or "no response"))
    end
    local n = resp.n or (resp.result and #resp.result or 0)
    return table.unpack(resp.result or {}, 1, n)
  end

  return setmetatable({
    socket = sock_path,
    verbs = function() return rpc("verbs") end,
    client = function() return rpc("client") end,
    status = function() return rpc("status") end,
    id = function() return rpc("id") end,
    peers = function() return rpc("peers") end,
    peer = function(name) return rpc("peer", name) end,
    routes = function() return rpc("routes") end,
    tunnels = function() return rpc("tunnels") end,
    tools = function() return rpc("tools") end,
  }, {
    __index = function(_, key)
      return function(arg) return rpc(key, arg) end
    end,
  })
end

return M
