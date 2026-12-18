# Kill switch (Workflow D)

While a file named `ENGAGED` exists in this folder, the containment server refuses every
containment action. Recovery (`containment_lift`) keeps working.

    make lab-kill      # engage: creates lab/killswitch/ENGAGED
    make lab-unkill    # release: removes it

It is outside every agent's reach on purpose (ADR 0016): the folder is mounted **read-only**
into the containment server, and no agent, tool or service can create or remove the file.
Only the operator, on this machine, can. If the server is started without a kill-switch path
it treats the switch as engaged (fail closed).

**Response time.** On Docker Desktop for Mac, the folder reaches the container through file
sharing, so a change can take a moment to show (incident #12). `make lab-smoke` check 31 measures
how long engaging and releasing each take and fails if either takes more than 10 seconds. In
production the switch would sit in a store with a known propagation time, not a shared folder.
