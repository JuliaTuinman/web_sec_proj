// 100 additional benign requests using the existing seeded database
// each new request will have a predefined expected response
// this is so we can test MQM's generalization to unseen inputs

const TEST = [];

// expected response for a product search or filter
function productsMatch(expected) {
  return (status, body) => {
    if (status !== 200 || !Array.isArray(body.products)) {
      return false;
    }

    const actual = body.products.map(p => p.name).sort();
    const wanted = [...expected].sort();

    return body.count === wanted.length &&
      JSON.stringify(actual) === JSON.stringify(wanted);
  };
}

// users not used in the original successful login tests
const users = {
  admin: 'Adm1n!SuperSecret',
  frank: 'frank_pw9',
  grace: 'gracepw!',
  heidi: 'heidi#77',
  ivan: 'ivan4ever'
};

// 10 login requests: 5 correct and 5 incorrect passwords
for (const [username, password] of Object.entries(users)) {
  TEST.push({
    name: 'new-login-' + username,
    path: '/login',
    json: { username, password },
    ok: (s, b) =>
      s === 200 &&
      b.success === true &&
      b.username === username
  });

  TEST.push({
    name: 'new-login-wrong-' + username,
    path: '/login',
    json: { username, password: 'incorrect123' },
    ok: (s, b) => s === 401 && b.success === false
  });
}

// 15 profile requests
for (const username of Object.keys(users)) {
  TEST.push({
    name: 'new-profile-' + username,
    path: '/profile',
    query: { username },
    ok: (s, b) => s === 200 && b.username === username
  });
}

for (let i = 1; i <= 9; i++) {
  TEST.push({
    name: 'new-profile-unknown-' + i,
    path: '/profile',
    query: { username: 'unknown-user-' + i },
    ok: s => s === 404
  });
}

TEST.push({
  name: 'new-profile-missing',
  path: '/profile',
  query: { source: 'directory' },
  ok: s => s === 404
});

// reproduce the catalog from seed.js
const catalog = {
  electronics: [
    'Laptop', 'Smartphone', 'Headphones', 'Tablet',
    'Smartwatch', 'Monitor', 'Keyboard', 'Mouse'
  ],
  books: [
    'Novel', 'Cookbook', 'Textbook',
    'Comic', 'Biography', 'Dictionary'
  ],
  clothing: [
    'T-Shirt', 'Jeans', 'Jacket',
    'Sneakers', 'Hat', 'Scarf'
  ],
  home: [
    'Lamp', 'Chair', 'Desk',
    'Blender', 'Kettle', 'Rug'
  ]
};

const products = [];
let n = 0;

for (const [category, names] of Object.entries(catalog)) {
  for (const name of names) {
    n++;

    products.push({
      name,
      category,
      price: 5 + ((n * 37) % 995)
    });
  }
}

// 22 successful searches not used in original training
const previouslyUsed = [
  'Laptop', 'Novel', 'Kettle', 'Jacket'
];

for (const product of products) {
  if (!previouslyUsed.includes(product.name)) {
    TEST.push({
      name: 'new-search-' + product.name,
      path: '/search',
      query: { q: product.name },
      ok: productsMatch([product.name])
    });
  }
}

// 12 legitimate searches with no matching products
const noMatches = [
  'Coffee Maker',
  'Water Bottle',
  'Red Backpack',
  'Wireless Charger',
  'Used Furniture',
  'Summer Sale',
  'Office Supplies',
  'Winter Coat',
  'Kitchen Table',
  'Blue Bicycle',
  'Gift Card',
  'Portable Speaker'
];

for (const q of noMatches) {
  TEST.push({
    name: 'new-search-no-match-' + q,
    path: '/search',
    query: { q },
    ok: productsMatch([])
  });
}

TEST.push({
  name: 'new-search-missing',
  path: '/search',
  query: { source: 'catalog' },
  ok: productsMatch([])
});

// 40 category and price filter requests
const prices = [
  0, 25, 50, 75, 100,
  200, 300, 450, 700, 1200
];

for (const category of Object.keys(catalog)) {
  for (const maxPrice of prices) {
    const expected = products
      .filter(p =>
        p.category === category &&
        p.price <= maxPrice
      )
      .map(p => p.name);

    TEST.push({
      name: `new-filter-${category}-${maxPrice}`,
      path: '/filter',
      query: {
        category,
        maxPrice: String(maxPrice)
      },
      ok: productsMatch(expected)
    });
  }
}

if (TEST.length !== 100) {
  throw new Error('Expected exactly 100 test requests');
}

module.exports = { TEST };
