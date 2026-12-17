<!-- 本文件为前端根组件, 挂载全局通知条与路由视图. -->
<template>
  <ToastBanner />
  <router-view />
</template>

<script setup>
import ToastBanner from './components/ToastBanner.vue'
</script>
