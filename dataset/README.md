# Dataset

Two labelled folders drive the evaluation:

```
dataset/
├── malicious/   # one subfolder per package, all expected MALICIOUS
└── benign/      # one subfolder per package, all expected clean
```

Each package subfolder should contain at least its `package.json` (and any
`.js` files that scripts reference).

## Collecting BENIGN packages (safe, easy)

Download popular, trusted packages as tarballs and extract them — **do not run
`npm install`** (that would execute install scripts):

```bash
cd dataset/benign
npm pack express          # downloads express-*.tgz, runs nothing
tar -xzf express-*.tgz    # creates ./package/
mv package express && rm express-*.tgz
```

Aim for 100–200 popular packages to measure false positives.

## Collecting MALICIOUS samples (handle with care)

Use **public threat-intelligence sources** that publish package names and
source snapshots, so you never have to install anything:

- OSV (osv.dev) — malicious npm advisories
- GitHub Advisory Database (ecosystem: npm)
- Security vendor write-ups that include the offending `package.json` / payload

Save only the relevant files (`package.json`, referenced scripts). Never
`npm install` a known-malicious package. See `../docs/ETHICS.md`.

Aim for 50–100 samples. Record the source URL for each in a `sources.csv`.

## Running the evaluation

```bash
python3 evaluation/evaluate.py --malicious dataset/malicious --benign dataset/benign
```
