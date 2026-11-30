import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { ml_kem768 } from "@noble/post-quantum/ml-kem";

export const sigKeys = () => ml_dsa65.keygen();
export const kemKeys = () => ml_kem768.keygen();
