package dev.voir.cloak.spring.web

import tools.jackson.databind.BeanDescription
import tools.jackson.databind.DeserializationConfig
import tools.jackson.databind.DeserializationContext
import tools.jackson.databind.deser.ValueInstantiator
import tools.jackson.databind.module.SimpleValueInstantiators

/**
 * Makes the sets the generated models declare for arrays with `uniqueItems` refuse a repeated item,
 * which a plain set would swallow. Jackson brings its own way to make a `LinkedHashSet` and asks for
 * another only to modify it, so that is where this one steps in.
 */
internal class StrictSets : SimpleValueInstantiators() {
    /** Replaces how a [LinkedHashSet] is made. */
    override fun modifyValueInstantiator(
        config: DeserializationConfig,
        beanDescRef: BeanDescription.Supplier,
        defaultInstantiator: ValueInstantiator,
    ): ValueInstantiator = if (beanDescRef.beanClass == LinkedHashSet::class.java) UniqueSetInstantiator else defaultInstantiator

    /** Makes a [UniqueSet]. */
    private object UniqueSetInstantiator : ValueInstantiator.Base(LinkedHashSet::class.java) {
        /** Sets start empty. */
        override fun canCreateUsingDefault(): Boolean = true

        /** An empty set. */
        override fun createUsingDefault(ctxt: DeserializationContext): Any = UniqueSet()
    }

    /** A set whose [add] refuses an item it holds. */
    private class UniqueSet : LinkedHashSet<Any?>() {
        /** Adds a new item. */
        override fun add(element: Any?): Boolean {
            require(super.add(element)) { "Repeats an earlier item" }
            return true
        }
    }
}
