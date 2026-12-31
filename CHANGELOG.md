# Changelog

## 1.10.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.9.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.8.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.7.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.6.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.5.0 — work-in-progress checkpoint

### M68000 lineA/lineF Opcode Support
- Implemented lineA (0xAxxx) and lineF (0xFxxx) opcode detection in M68000 disassembly
- Vector table handler references resolved at positions 0x0A and 0x0B
- Added `analyze_m68k_linea_linef()` function in `backend/main.py`
- Added `/api/m68k/{file_id}` endpoint (pending full API integration)

## 1.4.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.4.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.3.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

## 1.2.0 — work-in-progress checkpoint

### Added
- Switch statement analysis endpoint (`GET /api/switch/{file_id}`)
  - Detects jump table patterns in x86/x64 binaries
  - Recognizes cmp/conditional jump/indirect jump sequences
  - Extracts case values and target addresses from jump tables
  - Identifies comparison register and index register
- Frontend Switch Statement Analysis section with interactive UI
  - "Analyze Switches" button to trigger analysis
  - Displays detected switches with jump table address, case count
  - Shows case value → target address mapping tables
  - Displays comparison and index registers when detected
- Backend test for switch analysis endpoint
- Updated feature-plan.json with switch-decompilation marked as done
- Updated PLAN.md with switch-decompilation status and implementation paths
Partial code published for continued development. Known issues: STATUS.md.

## 1.1.0 — work-in-progress checkpoint

### Added
- Vtable analysis endpoint (`GET /api/vtable/{file_id}`)
  - Detects vtable structures (arrays of function pointers) in binaries
  - Resolves indirect calls through vtable indices to function names
  - Returns vtable entries with addresses, function names, and indices
- Frontend Vtable Analysis section with interactive UI
  - "Analyze Vtables" button to trigger analysis
  - Displays detected vtables with class names, addresses, and entry tables
  - Shows resolved indirect calls when vtables are not found
- Backend test for vtable analysis endpoint
- Updated feature-plan.json with vtable-resolution marked as done
- Updated PLAN.md with vtable-resolution status and implementation paths
Partial code published for continued development. Known issues: STATUS.md.

## 1.0.0 — work-in-progress checkpoint

Partial code published for continued development. Known issues: STATUS.md.

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-10-25

### Added
- Core infrastructure: FastAPI + React skeleton for reverse engineering workbench
- Backend API with binary upload (`POST /api/upload`)
- Disassembly endpoint using Capstone (`GET /api/disasm/{file_id}`)
  - Supports x86 (16/32/64-bit), ARM (32/64-bit), MIPS (32/64-bit LE/BE)
- Binary metadata endpoint (`GET /api/info/{file_id}`)
- Health check endpoint (`GET /health`)
- Frontend with file upload UI and disassembly table display
- Architecture/mode/offset/count controls for disassembly
- CORS configuration for frontend-backend integration
- Comprehensive test suite
  - Backend: 7 tests (health, upload, disassembly x86/ARM, binary info, 404)
  - Frontend: 4 tests (rendering, file selection, upload button state)

### Technical Details
- Backend: FastAPI, Uvicorn, Capstone 5.0.5, Pydantic 2
- Frontend: React 18, TypeScript, Vite, TanStack Query, Axios
- Testing: pytest (backend), Vitest + React Testing Library (frontend)

### Known Limitations
- In-memory binary storage (ephemeral)
- No authentication/authorization
- Disassembly view not virtualized for large outputs
- Basic error handling only

---

Alan Vo · [alanvo.net](https://alanvo.net) · [X: @alanvoasi](https://x.com/alanvoasi)
