// A small front-end bundle with two public keys in it. Neither is a leak:
// Supabase publishable keys and Stripe pk_ keys are meant to ship to the
// browser. They are here so the demo report shows the tool naming them
// correctly instead of screaming about them.
const supabaseKey = 'sb_publishable_demo_key_not_a_secret_0000';
const stripeKey = 'pk_test_demo_key_not_a_secret_0000';

const client = { supabaseKey, stripeKey };

document.addEventListener('DOMContentLoaded', () => {
  console.log('demo site ready', Object.keys(client).length);
});
