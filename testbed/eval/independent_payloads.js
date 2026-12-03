// 120 additional benign requests using the existing seeded database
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

// 20 /browse requests: case-insensitive "name contains" searches within a category,
// using text never sent in training. Expected rows follow the endpoint's own rule
// (substring, any case); the terms are plain letters, so regex and text agree.
const browseTerms = {
  electronics: ['top', 'MO', 'key'],
  books: ['ic', 'NOV', 'graph'],
  clothing: ['hat', 'S', 'ack'],
  home: ['la', 'CH', 'er']
};
const noBrowseMatch = {
  electronics: 'radio',
  books: 'atlas',
  clothing: 'boots',
  home: 'sofa'
};
const inCategory = (category, term) => products
  .filter(p =>
    p.category === category &&
    p.name.toLowerCase().includes(term.toLowerCase())
  )
  .map(p => p.name);

for (const [category, terms] of Object.entries(browseTerms)) {
  for (const name of [...terms, noBrowseMatch[category]]) {
    TEST.push({
      name: `new-browse-${category}-${name}`,
      path: '/browse',
      query: { category, name },
      ok: productsMatch(inCategory(category, name))
    });
  }
}

// name left out: the whole category (books is in the training set already)
for (const category of ['electronics', 'clothing', 'home']) {
  TEST.push({
    name: `new-browse-${category}-all`,
    path: '/browse',
    query: { category },
    ok: productsMatch(inCategory(category, ''))
  });
}

TEST.push({
  name: 'new-browse-missing-category',
  path: '/browse',
  query: { name: 'chair' },
  ok: s => s === 400
});

if (TEST.length !== 120) {
  throw new Error('Expected exactly 120 test requests');
}

module.exports = { TEST };
