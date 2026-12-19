// hands each renewed API token to the live circuit, which cannot read the cookie /auth/refresh re-issues
window.keeptrackSession = {
    relay: null,
    pendingToken: null,

    register: async function (relay) {
        this.relay = relay;
        if (this.pendingToken) {
            await this.push(this.pendingToken);
        }
    },

    push: async function (token) {
        // keeps a token renewed before the circuit is up, so that registering delivers it
        this.pendingToken = token;
        if (!this.relay) {
            return;
        }
        try {
            await this.relay.invokeMethodAsync('RenewTokenAsync', token);
            this.pendingToken = null;
        } catch {
            // the circuit is disconnected, and reconnecting reads the cookie again
        }
    }
};
