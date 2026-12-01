/*
 * Copyright 2026 QuantX.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 */
package com.licel.jcardsim.crypto;

/** Selects whether crypto engines copy key bytes at init or re-read the key object at use. */
public final class KeySemantics {
    public static final String PROPERTY = "qntx.sim.keySemantics";

    private static final ThreadLocal<Boolean> CURRENT_READ = new ThreadLocal<>();

    private KeySemantics() {}

    public static boolean propertyDefault() {
        return "read".equalsIgnoreCase(System.getProperty(PROPERTY, "copy"));
    }

    public static void bind(boolean readCurrentKeys) {
        CURRENT_READ.set(readCurrentKeys);
    }

    public static void unbind() {
        CURRENT_READ.remove();
    }

    public static boolean readCurrentKeys() {
        Boolean bound = CURRENT_READ.get();
        return bound != null ? bound : propertyDefault();
    }
}
