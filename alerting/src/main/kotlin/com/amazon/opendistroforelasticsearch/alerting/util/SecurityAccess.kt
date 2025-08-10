/*
 * Copyright 2025
 */
package com.amazon.opendistroforelasticsearch.alerting.util

import com.amazon.opendistroforelasticsearch.commons.authuser.User
import org.elasticsearch.client.Client
import org.elasticsearch.common.util.concurrent.ThreadContext

/**
 * Resolves the current authenticated user using X-Pack's SecurityContext when available.
 * This avoids reliance on Open Distro Security thread-context keys and works with X-Pack.
 *
 * Implementation uses reflection so we don't introduce a hard compile dependency on x-pack-core.
 * If security is disabled or classes are unavailable, returns null.
 */
object SecurityAccess {

    fun resolveUser(client: Client): User? = resolveUser(client.threadPool().threadContext)

    fun resolveUser(threadContext: ThreadContext): User? {
        return try {
            val scClazz = Class.forName("org.elasticsearch.xpack.core.security.SecurityContext")
            val ctor = scClazz.getConstructor(ThreadContext::class.java)
            val sc = ctor.newInstance(threadContext)
            val getUserMethod = scClazz.getMethod("getUser")
            val esUser = getUserMethod.invoke(sc) ?: return null

            val userClazz = esUser.javaClass
            val principal = userClazz.getMethod("principal").invoke(esUser) as String
            // roles() returns a Set<String>; cast to Kotlin Collection to avoid java.util.Set in Kotlin source
            val rolesAny = userClazz.getMethod("roles").invoke(esUser)
            val roles = when (rolesAny) {
                is Collection<*> -> rolesAny.map { it.toString() }
                null -> emptyList()
                else -> listOf(rolesAny.toString())
            }

            // Map X-Pack roles to both roles and backendRoles in our User model for Filter-By to work
            User(principal, roles, roles, listOf())
        } catch (t: Throwable) {
            // X-Pack not present or security disabled
            null
        }
    }
}
