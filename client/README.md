# SecureX web client

React 19 + Vite front end for SecureX. All encryption happens here, in
[`src/utils/crypto.js`](src/utils/crypto.js), using the browser's Web Crypto API.

```bash
cp .env.example .env
npm install
npm run dev        # http://localhost:5173
npm test           # 30 crypto correctness + security evals
npm run bench      # performance benchmark → evals/results/
npm run build
```

See the [main README](../README.md) for the architecture, security model and evaluation results.
