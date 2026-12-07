import { useEffect, useState } from "react";

import { exportPublicKey } from "../utils/crypto.js";
import { fetchUserPublicKey } from "../utils/publicKeyService.js";
import { computeSafetyNumber, formatSafetyNumber } from "../utils/protocol/safetyNumber.js";

/**
 * Signal-style 60-digit safety number for a private chat.
 * Both people see the same digits; if the server ever swaps a public key,
 * the number changes. Compare it in person or over a call.
 */
export default function SafetyNumberCard({ myUserId, contactUserId, contactPublicKey }) {
    const [digits, setDigits] = useState("");
    const [status, setStatus] = useState("loading");

    useEffect(() => {
        let cancelled = false;

        const load = async () => {
            setStatus("loading");
            setDigits("");

            try {
                const mine = await fetchUserPublicKey(myUserId);
                const [myKey, theirKey] = await Promise.all([
                    exportPublicKey(mine.publicKey),
                    exportPublicKey(contactPublicKey)
                ]);

                const number = await computeSafetyNumber(
                    { userId: myUserId, publicKey: myKey },
                    { userId: contactUserId, publicKey: theirKey }
                );

                if (!cancelled) {
                    setDigits(formatSafetyNumber(number));
                    setStatus("ready");
                }
            } catch (error) {
                console.error("Safety number unavailable:", error.message);
                if (!cancelled) setStatus("error");
            }
        };

        if (myUserId && contactUserId && contactPublicKey) {
            load();
        }

        return () => {
            cancelled = true;
        };
    }, [myUserId, contactUserId, contactPublicKey]);

    if (status === "error") {
        return null;
    }

    const groups = digits ? digits.split(" ") : [];

    return (
        <div className="sx-safety-number" aria-live="polite">
            <small>Safety number (compare on both phones)</small>
            {status === "loading" ? (
                <p className="sx-safety-fingerprint">Calculating…</p>
            ) : (
                <div
                    className="sx-safety-fingerprint"
                    style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(4, auto)",
                        gap: "4px 12px",
                        fontFamily: "monospace",
                        letterSpacing: "1px",
                        margin: "6px 0 10px"
                    }}
                >
                    {groups.map((group, index) => (
                        <span key={index}>{group}</span>
                    ))}
                </div>
            )}
        </div>
    );
}
